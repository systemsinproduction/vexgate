"""One approval must never silence a different finding, and "fixed" must mean a scan actually looked.

Fixture shapes are trimmed from real output of Trivy 0.77.0, Grype 0.124.0, OSV-Scanner 2.8.1,
npm audit (npm 10), pip-audit 2.10.1, Semgrep 1.118.0 and Gitleaks 8.24.2.
"""
from __future__ import annotations

from datetime import date
import json
import os
from pathlib import Path
import time
from typing import Any

import pytest

from vexgate.cli import main
from vexgate.context import enclosing_context
from vexgate.cyclonedx import build_cyclonedx_vex
from vexgate.engine import evaluate_gate, render_markdown
from vexgate.models import Coverage, Decision, DecisionStatus, Finding, FindingCategory, FindingOutcome, Severity
from vexgate.openvex import build_openvex
from vexgate.parsers import load_scan_set, split_scan_spec
from vexgate.store import DecisionStore

TODAY = date(2026, 12, 20)
LODASH_GHSA = "GHSA-35jh-r3h4-6jhm"
LODASH_CVE = "CVE-2021-23337"


# --------------------------------------------------------------------------- helpers

def write(path: Path, data: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return path


def trivy(name: str, results: list[dict], kind: str = "filesystem") -> dict:
    return {"SchemaVersion": 2, "ArtifactName": name, "ArtifactType": kind, "Results": results}


def trivy_vuln(cve: str = LODASH_CVE, pkg: str = "lodash", ver: str = "4.17.20", sev: str = "HIGH", **extra: Any) -> dict:
    return {"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": ver, "Severity": sev, **extra}


def lock_result(target: str = "package-lock.json", *vulns: dict) -> dict:
    return {"Target": target, "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": list(vulns)}


def image(name: str, *vulns: dict, os: str = "debian 12.8") -> dict:
    return trivy(name, [{"Target": f"{name} ({os})", "Class": "os-pkgs", "Type": "debian", "Vulnerabilities": list(vulns)}], "container_image")


def npm_audit(ghsa: str = LODASH_GHSA, pkg: str = "lodash") -> dict:
    return {"auditReportVersion": 2, "vulnerabilities": {pkg: {
        "name": pkg, "severity": "high", "nodes": [f"node_modules/{pkg}"], "range": "<=4.17.20", "fixAvailable": True,
        "via": [{"source": 1, "name": pkg, "title": "Command Injection", "url": f"https://github.com/advisories/{ghsa}", "severity": "high"}],
    }}}


def lockfile(pkg: str = "lodash", ver: str = "4.17.20") -> dict:
    return {"lockfileVersion": 3, "packages": {"": {"name": "x"}, f"node_modules/{pkg}": {"version": ver}}}


def sarif(tool: str, results: list[dict], rules: list[str] | None = None, **run: Any) -> dict:
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool, "rules": [{"id": r} for r in rules or []]}}, "results": results, **run}]}


def hit(uri: str, line: int, snippet: str | None = None, rule: str = "shell-true", **extra: Any) -> dict:
    region: dict[str, Any] = {"startLine": line, "endLine": line, "startColumn": 5, "endColumn": 30}
    if snippet is not None:
        region["snippet"] = {"text": snippet}
    return {"ruleId": rule, "level": "error", "message": {"text": "m"}, **extra,
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": region}}]}


def semgrep(root: Path, file: str, marker: str = "shell=True", rules: list[str] | None = None) -> Path:
    """Produce what Semgrep would report for every line of `file` containing `marker`."""
    lines = (root / file).read_text(encoding="utf-8").split("\n")
    return write(root / "semgrep.sarif", sarif(
        "Semgrep OSS", [hit(file, i, ln) for i, ln in enumerate(lines, 1) if marker in ln], rules or ["shell-true"]
    ))


class Repo:
    """A checkout with a .vexgate store, driven the way CI drives it."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.store = DecisionStore(root)
        self.store.init()

    def load(self, *scans: Any):
        return load_scan_set(scans, root=self.root, known_aliases=self.store.alias_map())

    def gate(self, *scans: Any, **kw: Any):
        got = self.load(*scans)
        return evaluate_gate(
            got.findings, self.store.load_decisions(extra_findings=got.findings, as_of=TODAY), self.store.load_state(),
            coverage=got.coverage, as_of=TODAY, **kw,
        )

    def record(self, *scans: Any, at: str = "2026-12-10T00:00:00Z") -> dict:
        got = self.load(*scans)
        return self.store.update_state_from_scan(
            got.findings, timestamp=at, coverage=got.coverage, decisions=self.store.load_decisions(as_of=TODAY)
        )

    def decide(self, f: Finding, status: str = "not_affected", **kw: Any) -> Decision:
        fields: dict[str, Any] = dict(
            fingerprint=f.fingerprint, status=DecisionStatus(status), reason="reviewed", rule_id=f.rule_id,
            target=f.location, package=f.package, category=f.category.value, decided_at="2026-12-15T00:00:00Z",
        )
        if status in ("accepted_risk", "under_investigation") or f.category == FindingCategory.SAST:
            fields["expires_on"] = "2027-03-01"
        return self.store.upsert_decision(Decision(**{**fields, **kw}), as_of=TODAY)


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    return Repo(tmp_path)


def outcomes(rep) -> list[str]:
    return [it.outcome.value for it in rep.items]


# --------------------------------------------------------------------------- 1. code findings

SAFE = 'import subprocess\n\ndef list_tmp():\n    cmd = "ls /tmp"\n    subprocess.run(cmd, shell=True)\n'


def approve_safe_code(repo: Repo) -> None:
    write(repo.root / "app/b.py", SAFE)
    repo.decide(repo.load(semgrep(repo.root, "app/b.py")).findings[0])
    assert repo.gate(repo.root / "semgrep.sarif").passed


def test_same_line_in_another_function_is_not_covered_by_an_approval(repo: Repo):
    approve_safe_code(repo)
    write(repo.root / "app/b.py", SAFE + '\ndef handler(request):\n    cmd = request.args["cmd"]\n    subprocess.run(cmd, shell=True)\n')
    rep = repo.gate(semgrep(repo.root, "app/b.py"))
    assert not rep.passed
    assert sorted(outcomes(rep)) == ["NEW", "SUPPRESSED"]
    assert rep.blocking_items[0].finding.line == 9


def test_making_the_input_of_an_approved_line_dangerous_needs_a_new_review(repo: Repo):
    approve_safe_code(repo)
    write(repo.root / "app/b.py", SAFE.replace('"ls /tmp"', 'request.args["cmd"]'))
    rep = repo.gate(semgrep(repo.root, "app/b.py"))
    assert not rep.passed and outcomes(rep) == ["NEW"]


@pytest.mark.parametrize("edited", [
    "import os\n" + SAFE.replace("\ndef list_tmp", "\ndef other():\n    return 1\n\ndef list_tmp"),  # moved down
    SAFE.replace("\n", "\r\n"),                                                                   # line endings
    SAFE + "\n\n",
])
def test_unrelated_edits_keep_an_approval(repo: Repo, edited: str):
    approve_safe_code(repo)
    (repo.root / "app/b.py").write_bytes(edited.encode())
    assert repo.gate(semgrep(repo.root, "app/b.py")).passed


def test_two_identical_calls_in_one_function_are_two_findings(repo: Repo):
    write(repo.root / "a.py", "def f(x):\n    run(x, shell=True)\n    x = get()\n    run(x, shell=True)\n")
    found = repo.load(semgrep(repo.root, "a.py")).findings
    assert len({f.fingerprint for f in found}) == 2


@pytest.mark.parametrize("recorded_before_approval", [False, True])
def test_changed_approved_code_blocks_even_when_existing_findings_are_allowed(repo: Repo, recorded_before_approval: bool):
    """`--allow-existing-open` tolerates old unreviewed findings, not approved code that became something else."""
    if recorded_before_approval:
        write(repo.root / "app/b.py", SAFE)
        repo.record(semgrep(repo.root, "app/b.py"))
        approve_safe_code(repo)
    else:
        approve_safe_code(repo)
        repo.record(repo.root / "semgrep.sarif")
    write(repo.root / "app/b.py", SAFE.replace('"ls /tmp"', 'request.args["cmd"]'))
    scan = semgrep(repo.root, "app/b.py")
    rep = repo.gate(scan, allow_existing_open=True)
    assert not rep.passed and "changed since it was approved" in rep.items[0].note
    # ... and it still blocks after main has recorded the new version of the code.
    repo.record(scan, at="2026-12-16T00:00:00Z")
    assert not repo.gate(scan, allow_existing_open=True).passed


def test_editing_unreviewed_code_is_neither_a_fix_nor_a_regression(repo: Repo):
    write(repo.root / "app/b.py", SAFE)
    repo.record(semgrep(repo.root, "app/b.py"))
    write(repo.root / "app/b.py", SAFE.replace("/tmp", "/var"))
    scan = semgrep(repo.root, "app/b.py")
    rep = repo.gate(scan)
    assert outcomes(rep) == ["OPEN"] and rep.fixed_items == []
    repo.record(scan)
    write(repo.root / "app/b.py", SAFE)  # revert the edit
    assert outcomes(repo.gate(semgrep(repo.root, "app/b.py"))) == ["OPEN"]


def test_fixed_code_finding_regresses_even_if_its_function_changed(repo: Repo):
    write(repo.root / "app/b.py", SAFE)
    repo.record(semgrep(repo.root, "app/b.py"))
    clean = write(repo.root / "clean.sarif", sarif("Semgrep OSS", [], ["shell-true"]))
    repo.record(clean, at="2026-12-11T00:00:00Z")
    write(repo.root / "app/b.py", SAFE.replace("/tmp", "/var"))
    assert outcomes(repo.gate(semgrep(repo.root, "app/b.py"))) == ["REGRESSED"]


def test_code_approvals_require_an_expiry_date(repo: Repo):
    write(repo.root / "app/b.py", SAFE)
    f = repo.load(semgrep(repo.root, "app/b.py")).findings[0]
    with pytest.raises(ValueError, match="requires an expires_on"):
        repo.decide(f, expires_on=None)
    # A hand-written entry that omits the category gets past validation, but not past the gate.
    dec = Decision(fingerprint=f.fingerprint, status=DecisionStatus.NOT_AFFECTED, reason="ok")
    rep = evaluate_gate([f], {f.fingerprint: dec}, {}, as_of=TODAY)
    assert outcomes(rep) == ["EXPIRED"] and not rep.passed


def test_missing_or_stale_source_is_reported_and_never_matches_a_reviewed_approval(repo: Repo):
    approve_safe_code(repo)
    write(repo.root / "app/b.py", "# rewritten after the scan\n" * 9)
    got = repo.load(repo.root / "semgrep.sarif")
    assert got.findings[0].identity == "text" and "changed since the scan" in got.warnings[0]
    assert not repo.gate(repo.root / "semgrep.sarif").passed


def test_source_lookup_stays_inside_the_repository(repo: Repo):
    outside = write(repo.root.parent / f"{repo.root.name}-outside.py", "def f():\n    run(x, shell=True)\n")
    uris = [f"../{outside.name}"]
    try:
        (repo.root / "link.py").symlink_to(outside)
        uris.insert(0, "link.py")
    except OSError as exc:
        if getattr(exc, "winerror", None) != 1314:
            raise
    for uri in uris:
        scan = write(repo.root / "s.sarif", sarif("Semgrep", [hit(uri, 2, "    run(x, shell=True)")]))
        assert repo.load(scan).findings[0].identity == "text"


@pytest.mark.parametrize("name,src,must,must_not", [
    ("a.py", "@login_required\ndef outer(r):\n    cmd = r.x\n    def inner():\n        run(cmd)  # SINK\n    return inner\ndef z(): pass\n", ["@login_required", "cmd = r.x"], ["def z"]),
    ("a.js", "const app = x()\napp.get('/a', (q, s) => {\n  s.send(1)\n})\napp.post('/b', auth, (q, s) => {\n  exec(q.c) // SINK\n})\n", ["auth"], ["'/a'"]),
    ("a.js", "function o(req) {\n  const cmd = req.q;\n  return xs.map((x) => {\n    exec(cmd); // SINK\n  });\n}\nfunction z() {}\n", ["const cmd"], ["function z"]),
    ("a.js", "const o = {\n  a() { return 1; },\n  b: async function (p) {\n    const c = p.q;\n    eval(c); // SINK\n  },\n};\n", ["const c"], ["return 1"]),
    ("a.swift", "class A {\n  func a() { print(\"}\") }\n  @MainActor\n  func b(_ s: String) throws -> Int {\n    let t = \"x \\(s) {\"\n    run(t) // SINK\n  }\n}\n", ["func b", "MainActor"], ["func a"]),
    ("a.kt", "class A(val x: Int) {\n  fun a() { }\n  @Secured(\"x\")\n  fun b(s: String) {\n    val q = \"\"\"{ \" \"\"\"\n    run(s) // SINK\n  }\n}\n", ["Secured", "val q"], ["fun a"]),
    ("a.scala", "object A {\n  def a(): Unit = { println(\"}\") }\n  def b(s: String): Unit = {\n    run(s) // SINK\n  }\n}\n", ["def b"], ["def a"]),
    ("a.groovy", "class A {\n  def a() { println \"}\" }\n  def b(String s) {\n    s.execute() // SINK\n  }\n}\n", ["def b"], ["def a"]),
    ("a.dart", "class A {\n  void a() { print('}'); }\n  Future<int> b(String s) async {\n    run(s); // SINK\n  }\n}\n", ["b(String s)"], ["void a"]),
    ("a.m", "- (void)a { NSLog(@\"}\"); }\n- (void)b:(NSString *)s with:(int)n {\n  system(s); // SINK\n}\n", ["b:(NSString"], ["(void)a"]),
    ("a.cpp", "int a() { return 1'000; }\nvoid b(const char* s) {\n  auto r = R\"x(}\")x\";\n  system(s); // SINK\n}\n", ["void b", "auto r"], ["int a"]),
    ("a.ts", "class C {\n  @UseGuards(AuthGuard)\n  foo(b: {a: string}) {\n    const t = `x ${ {k: '}'}.k } {`;\n    exec(b.a) // SINK\n  }\n  bar() {}\n}\n", ["UseGuards", "const t"], ["bar"]),
    ("A.java", "class A extends B {\n  @PreAuthorize(\"admin\")\n  public void foo(String c)\n      throws IOException\n  {\n    char q = '}';\n    run(c); // SINK\n  }\n  void bar() {}\n}\n", ["PreAuthorize", "char q"], ["bar"]),
    ("a.go", "package main\nfunc A() {}\nfunc (s *S) B(r *R) (int, error) {\n\tc := `{\"raw`\n\trun(c) // SINK\n\treturn 1, nil\n}\n", ["func (s *S) B", "c :="], ["func A"]),
    ("a.rs", "fn a<'a>(x: &'a str) -> char { '{' }\nfn b() {\n  let s = r#\"}\"{\"#;\n  run(s); // SINK\n}\n", ["fn b", "let s"], ["fn a"]),
    ("a.cs", "class A {\n  void X() { var p = @\"C:\\\"; }\n  void Y(string s) {\n    Run(s); // SINK\n  }\n}\n", ["void Y"], ["void X"]),
    ("a.php", "<?php\nfunction z() {}\nfunction a($x) {\n  $y = \"a{$x}\";\n  system($y); // SINK\n}\n", ["function a", "$y ="], ["function z"]),
    ("a.c", "static int a(void) { return '}'; }\nint b(char *s)\n{\n  system(s); /* SINK } */\n}\n", ["int b"], ["int a"]),
    # Anything not understood falls back to the whole file.
    ("a.rb", "def a\nend\ndef b\n  system(x) # SINK\nend\n", ["def a", "def b"], []),
    ("a.js", "function a() {\n  exec(x) // SINK\n", ["function a"], []),
    ("a.py", "CMD = 1\ndef f(): pass\nrun(CMD)  # SINK\n", ["CMD = 1", "def f"], []),
])
def test_enclosing_context(name: str, src: str, must: list[str], must_not: list[str]):
    line = next(i for i, ln in enumerate(src.split("\n"), 1) if "SINK" in ln)
    ctx = enclosing_context(src, name, line)
    assert all(m in ctx for m in must) and not any(m in ctx for m in must_not), ctx


def test_warnings_about_scanned_code_do_not_change_its_context(recwarn: pytest.WarningsRecorder):
    src = 'def z(): pass\ndef f(x):\n    p = "\\d"\n    run(x)\n'
    assert "def z" not in enclosing_context(src, "a.py", 4)
    assert len(recwarn) == 0


def test_moving_a_call_out_of_its_guard_changes_the_context():
    guarded = "def f(x):\n    if ok(x):\n        log(x)\n        run(x)\n"
    unguarded = "def f(x):\n    if ok(x):\n        log(x)\n    run(x)\n"  # only the indentation differs
    assert enclosing_context(guarded, "a.py", 4) != enclosing_context(unguarded, "a.py", 4)


# --------------------------------------------------------------------------- 2. monorepos and paths

def test_npm_audit_projects_are_kept_apart(repo: Repo):
    for d in ("web", "admin"):
        write(repo.root / d / "package-lock.json", lockfile())
        write(repo.root / d / "audit.json", npm_audit())
    web = repo.load(repo.root / "web/audit.json").findings
    assert web[0].target == "web/package-lock.json"
    repo.decide(web[0])
    assert repo.gate(repo.root / "web/audit.json").passed
    assert not repo.gate(repo.root / "admin/audit.json").passed
    # Reports saved elsewhere are matched by naming the project.
    moved = write(repo.root / "out/npm-web.json", npm_audit())
    assert repo.gate(f"{moved}::web").passed and repo.gate(f"{moved}::web/package-lock.json").passed
    assert not repo.gate(f"{moved}::admin").passed


def test_reports_without_a_known_project_are_refused(repo: Repo):
    report = write(repo.root / "reports/npm.json", npm_audit())
    with pytest.raises(ValueError, match=r"npm\.json::package-lock\.json"):
        repo.load(report)
    write(repo.root / "reports/package-lock.json", lockfile("react", "18.0.0"))
    with pytest.raises(ValueError, match="is not about reports/package-lock.json"):
        repo.load(report)
    pip = {"dependencies": [{"name": "requests", "version": "2.25.0", "vulns": [{"id": "PYSEC-2023-74", "aliases": ["CVE-2023-32681"]}]}]}
    report = write(repo.root / "reports/pip.json", pip)
    with pytest.raises(ValueError, match=r"pip\.json::requirements\.txt"):
        repo.load(report)
    write(repo.root / "reports/requirements.txt", "django==5.0\n")
    with pytest.raises(ValueError, match="share no packages"):
        repo.load(report)
    assert repo.load(f"{report}::api/requirements.txt").findings[0].target == "api/requirements.txt"


def test_scanning_a_subfolder_finds_the_same_finding(repo: Repo):
    """`trivy fs web` reports a bare `package-lock.json`; OSV-Scanner prints absolute paths."""
    whole = write(repo.root / "1.json", trivy(".", [lock_result("web/package-lock.json", trivy_vuln()), lock_result("admin/package-lock.json", trivy_vuln())], "repository"))
    web = write(repo.root / "2.json", trivy("web", [lock_result("package-lock.json", trivy_vuln())]))
    absolute = write(repo.root / "3.json", trivy(str(repo.root / "web"), [lock_result("package-lock.json", trivy_vuln())]))
    one_file = write(repo.root / "4.json", trivy("web/package-lock.json", [lock_result("package-lock.json", trivy_vuln())]))
    grype = write(repo.root / "5.json", {"descriptor": {"name": "grype"}, "source": {"type": "directory", "target": "web"}, "matches": [{
        "vulnerability": {"id": LODASH_GHSA, "severity": "High"}, "relatedVulnerabilities": [{"id": LODASH_CVE}],
        "artifact": {"name": "lodash", "version": "4.17.20", "type": "npm", "purl": "pkg:npm/lodash@4.17.20", "locations": [{"path": "/package-lock.json"}]}}]})
    osv = write(repo.root / "6.json", {"results": [{"source": {"path": str(repo.root / "web/package-lock.json"), "type": "lockfile"}, "packages": [{
        "package": {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"}, "vulnerabilities": [{"id": LODASH_GHSA}],
        "groups": [{"ids": [LODASH_GHSA], "aliases": [LODASH_CVE, LODASH_GHSA], "max_severity": "7.2"}]}]}]})
    everywhere = {f.target: f.fingerprint for f in repo.load(whole).findings}
    assert everywhere["web/package-lock.json"] != everywhere["admin/package-lock.json"]
    for scan in (web, absolute, one_file, grype, osv):
        assert [f.fingerprint for f in repo.load(scan).findings] == [everywhere["web/package-lock.json"]], scan


def test_parent_folders_and_letter_case_are_significant(repo: Repo):
    scans = [write(repo.root / f"{i}.json", trivy(".", [lock_result(t, trivy_vuln())])) for i, t in enumerate(("lib/package-lock.json", "../lib/package-lock.json", "Lib/package-lock.json"))]
    assert len(repo.load(*scans).findings) == 3


def test_malformed_reports_fail_with_a_clear_error(repo: Repo, capsys: pytest.CaptureFixture[str]):
    scan = write(repo.root / "t.json", trivy(".", ["not an object"]))
    assert main(["--root", str(repo.root), "check", str(scan)]) == 2
    assert "Malformed scan file" in capsys.readouterr().err


def test_many_findings_in_one_file_stay_fast(repo: Repo):
    """Files are analysed once, not once per finding. The quadratic version needed over a minute for this."""
    n = 8000
    write(repo.root / "a.js", "".join(f"function f{i}(q) {{\n  const c = q.x{i};\n  exec(c);\n}}\n" for i in range(n)))
    scan = write(repo.root / "s.sarif", sarif("Semgrep", [hit("a.js", 4 * i + 3, "  exec(c);") for i in range(n)]))
    start = time.perf_counter()
    found = repo.load(scan).findings
    assert len({f.fingerprint for f in found}) == n and time.perf_counter() - start < 20


def test_scan_spec_syntax(tmp_path: Path):
    if os.name != "nt":  # Windows does not allow ":" in a file name
        odd = write(tmp_path / "a::b.json", "{}")
        assert split_scan_spec(odd) == (odd, "")
    assert split_scan_spec("npm.json::web/package-lock.json") == (Path("npm.json"), "web/package-lock.json")
    assert split_scan_spec(r"C:\scans\npm.json::web") == (Path(r"C:\scans\npm.json"), "web")
    with pytest.raises(ValueError, match="FILE::TARGET"):
        split_scan_spec("npm.json::")


# --------------------------------------------------------------------------- 3. container images

def test_two_images_on_the_same_distro_do_not_share_approvals(repo: Repo):
    openssl = trivy_vuln("CVE-2024-1", "openssl", "3.0.11-1", "CRITICAL")
    api, worker = write(repo.root / "api.json", image("api:1", openssl)), write(repo.root / "worker.json", image("worker:1", openssl))
    repo.decide(repo.load(api).findings[0])
    assert repo.gate(api).passed
    rep = repo.gate(worker)
    assert not rep.passed and "worker: os:debian-12" in render_markdown(rep)


@pytest.mark.parametrize("a,b,same", [
    ("api:1", "api:2", True),
    ("api@sha256:" + "a" * 64, "api:latest", True),
    ("alpine:3.12", "docker.io/library/alpine:3.13", True),
    ("localhost:5000/api:1", "localhost:5000/api:2", True),
    ("ghcr.io/org/api:1", "ghcr.io/org/worker:1", False),
    ("ghcr.io/org/api:1", "docker.io/org/api:1", False),
])
def test_image_names(repo: Repo, a: str, b: str, same: bool):
    v = trivy_vuln("CVE-2024-1", "openssl", "3.0.11")
    got = repo.load(write(repo.root / "a.json", image(a, v)), write(repo.root / "b.json", image(b, v, os="debian 13.1")))
    assert len(got.findings) == (1 if same else 2)


def test_unnamed_image_must_be_named(repo: Repo):
    scan = write(repo.root / "a.json", image("sha256:" + "a" * 64, trivy_vuln("CVE-2024-1", "openssl", "3.0.11")))
    with pytest.raises(ValueError, match="no name"):
        repo.load(scan)
    assert repo.load(f"{scan}::ghcr.io/org/api:9").findings[0].artifact == "ghcr.io/org/api"


def test_image_packages_match_across_scanners_and_survive_patch_releases(repo: Repo):
    def trivy_img(ver: str) -> dict:
        return trivy("api:1", [{"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg", "Vulnerabilities": [trivy_vuln(
            "CVE-2024-2", "requests", ver, PkgPath=f"usr/lib/python3.12/site-packages/requests-{ver}.dist-info/METADATA",
            PkgIdentifier={"PURL": f"pkg:pypi/requests@{ver}"})]}], "container_image")
    grype = {"descriptor": {"name": "grype"}, "distro": {"name": "debian", "version": "12"}, "source": {"type": "image", "target": {"userInput": "api:1"}}, "matches": [{
        "vulnerability": {"id": "CVE-2024-2", "severity": "High"}, "artifact": {"name": "requests", "version": "2.31.0", "type": "python", "purl": "pkg:pypi/requests@2.31.0",
        "locations": [{"path": "/usr/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA"}]}}]}
    trivy_sarif = sarif("Trivy", [{"ruleId": "CVE-2024-2", "level": "error", "message": {"text": "Package: requests\nInstalled Version: 2.31.0\nVulnerability CVE-2024-2\nSeverity: HIGH\nFixed Version: 2.32"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "usr/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA"}}}]}], properties={"imageName": "api:1"})
    scans = [write(repo.root / f"{i}.json", d) for i, d in enumerate((trivy_img("2.31.0"), trivy_img("2.31.1"), grype, trivy_sarif))]
    assert len(repo.load(*scans).findings) == 1
    assert len(repo.load(scans[0], write(repo.root / "v3.json", trivy_img("3.0.0"))).findings) == 2  # new major version


def test_trivy_image_sarif_matches_json_for_os_packages(repo: Repo):
    js = write(repo.root / "a.json", image("docker.io/library/alpine:3.12.0", trivy_vuln("CVE-2021-36159", "apk-tools", "2.10.5-r1", "CRITICAL"), os="alpine 3.12.0"))
    sa = write(repo.root / "a.sarif", sarif("Trivy", [{"ruleId": "CVE-2021-36159", "level": "error", "message": {"text": "Package: apk-tools\nInstalled Version: 2.10.5-r1\nSeverity: CRITICAL"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "library/alpine"}}}]}], properties={"imageName": "alpine:3.12.0"}))
    got = repo.load(sa, js).findings
    assert len(got) == 1 and got[0].target == "os:alpine-3.12"


def test_grype_sarif_ids_are_cleaned_up(repo: Repo):
    msg = "A critical vulnerability in apk package: libcrypto1.1, version 1.1.1g-r0 was found in image alpine:3.12.0 at: /lib/apk/db/installed"
    scan = write(repo.root / "g.sarif", sarif("grype", [{"ruleId": "CVE-2021-3711-libcrypto1.1", "level": "error", "message": {"text": msg},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "alpine//lib/apk/db/installed"}}}]}]))
    js = write(repo.root / "t.json", image("alpine:3.12.0", trivy_vuln("CVE-2021-3711", "libcrypto1.1", "1.1.1g-r0"), os="alpine 3.12.0"))
    (f,) = repo.load(scan, js).findings
    assert (f.rule_id, f.package, f.severity) == ("CVE-2021-3711", "libcrypto1.1", Severity.CRITICAL)


# --------------------------------------------------------------------------- 4. aliases

def test_npm_audit_and_trivy_agree_on_one_finding(repo: Repo):
    write(repo.root / "package-lock.json", lockfile())
    npm = write(repo.root / "npm.json", npm_audit())
    tri = write(repo.root / "trivy.json", trivy(".", [lock_result("package-lock.json", trivy_vuln(VendorIDs=[LODASH_GHSA]))]))
    assert repo.load(npm).findings[0].rule_id == LODASH_GHSA

    # Decided from npm audit alone; still applies once Trivy reveals the CVE.
    repo.decide(repo.load(npm).findings[0])
    repo.record(npm)
    (f,) = repo.load(npm, tri).findings
    assert f.rule_id == LODASH_CVE and f.aliases == (LODASH_GHSA,)
    assert outcomes(repo.gate(npm, tri)) == ["SUPPRESSED"]
    state = repo.record(npm, tri, at="2026-12-11T00:00:00Z")
    assert [(r["rule_id"], r["status"]) for r in state["findings"].values()] == [(LODASH_CVE, "active")]

    # From then on npm audit alone resolves to the CVE through state.json.
    assert repo.load(npm).findings[0].fingerprint == f.fingerprint
    assert outcomes(repo.gate(npm)) == ["SUPPRESSED"]


def test_vendor_bulletins_are_not_aliases(repo: Repo):
    """One RHSA covers many CVEs, so treating it as another name for one of them would merge different flaws."""
    scan = write(repo.root / "a.json", image("api:1", trivy_vuln("CVE-2024-1", "x", "1.0", VendorIDs=["RHSA-2024:1"]), trivy_vuln("CVE-2024-2", "x", "1.0", VendorIDs=["RHSA-2024:1"])))
    got = repo.load(scan).findings
    assert len(got) == 2 and all(f.aliases == () for f in got)


# --------------------------------------------------------------------------- 5. secrets

KEY_A, KEY_B = "AKIAUJZDEGXDNCF32EPF", "AKIAQ7RZLXKJHMNPW3TV"


def gitleaks(*hits: tuple[int, str], commit: str = "add config") -> dict:
    meta = {"commitSha": "abc", "email": "e", "author": "a", "date": "d", "commitMessage": commit}
    return sarif("gitleaks", [hit("cfg.py", ln, v, "aws-access-token", partialFingerprints=meta) for ln, v in hits], ["aws-access-token", "jwt"])


def test_two_secrets_in_one_commit_are_two_findings(repo: Repo):
    both = write(repo.root / "g.sarif", gitleaks((1, KEY_A), (22, KEY_B)))
    found = repo.load(both).findings
    assert len(found) == 2
    repo.decide(found[0], "accepted_risk")
    assert not repo.gate(both).passed


def test_a_secret_is_recognised_by_its_value(repo: Repo):
    fps = [
        {f.fingerprint for f in repo.load(write(repo.root / "g.sarif", g)).findings}
        for g in (gitleaks((1, KEY_A)), gitleaks((90, KEY_A), commit="other"), gitleaks((1, KEY_A), (90, KEY_A)))
    ]
    assert fps[0] == fps[1] == fps[2] and len(fps[0]) == 1


def test_secret_key_makes_fingerprints_unguessable(repo: Repo, monkeypatch: pytest.MonkeyPatch):
    scan = write(repo.root / "g.sarif", gitleaks((1, KEY_A)))
    seen = [repo.load(scan).findings[0].fingerprint]
    for key in ("one", "two"):
        monkeypatch.setenv("VEXGATE_SECRET_KEY", key)
        seen.append(repo.load(scan).findings[0].fingerprint)
    assert len(set(seen)) == 3
    assert KEY_A not in json.dumps(repo.record(scan))


def test_deleting_a_secret_does_not_close_it(repo: Repo):
    leaked = write(repo.root / "g.sarif", gitleaks((1, KEY_A)))
    clean = write(repo.root / "clean.sarif", gitleaks())
    f = repo.load(leaked).findings[0]
    repo.record(leaked)
    rep = repo.gate(clean)
    assert not rep.passed and rep.fixed_items == [] and "Git history" in rep.items[0].note
    assert repo.record(clean)["findings"][f.fingerprint]["status"] == "active"

    repo.decide(f, "rotated")
    rep = repo.gate(clean)
    assert rep.passed and [x["fingerprint"] for x in rep.fixed_items] == [f.fingerprint]
    assert repo.record(clean)["findings"][f.fingerprint]["status"] == "fixed"
    # A dead credential is harmless wherever it still shows up, e.g. in history scans.
    assert outcomes(repo.gate(leaked)) == ["SUPPRESSED"]


@pytest.mark.parametrize("masked", ["REDACTED", "AKIAUJZD...", "********************"])
def test_rotated_is_not_trusted_when_the_scanner_hides_the_value(repo: Repo, masked: str):
    scan = write(repo.root / "g.sarif", gitleaks((1, masked)))
    f = repo.load(scan).findings[0]
    assert f.identity == "line"
    repo.decide(f, "rotated")
    rep = repo.gate(scan)
    assert not rep.passed and "may be a different secret" in rep.items[0].note


def test_masked_secret_moving_down_is_not_a_second_leak(repo: Repo):
    repo.record(write(repo.root / "g.sarif", gitleaks((5, "REDACTED"))))
    rep = repo.gate(write(repo.root / "g.sarif", gitleaks((9, "REDACTED"))))
    assert outcomes(rep) == ["NEW"] and "may not be the one seen before" in rep.items[0].note


def test_a_new_masked_secret_does_not_inherit_a_closed_one(repo: Repo):
    old = write(repo.root / "1.sarif", gitleaks((5, "REDACTED")))
    repo.record(old)
    repo.decide(repo.load(old).findings[0], "rotated")
    repo.record(write(repo.root / "2.sarif", gitleaks()), at="2026-12-16T00:00:00Z")
    assert [r["status"] for r in repo.store.load_state()["findings"].values()] == ["fixed"]
    assert outcomes(repo.gate(write(repo.root / "3.sarif", gitleaks((9, "REDACTED"))))) == ["NEW"]


def test_rotated_only_applies_to_secrets(repo: Repo):
    f = repo.load(write(repo.root / "t.json", trivy(".", [lock_result("package-lock.json", trivy_vuln())]))).findings[0]
    with pytest.raises(ValueError, match="only applies to secrets"):
        repo.decide(f, "rotated")


# --------------------------------------------------------------------------- 6. misconfigurations

def test_identical_misconfigured_blocks_are_counted(repo: Repo):
    def cfg(*starts: int) -> dict:
        return trivy(".", [{"Target": "k8s.yaml", "Class": "config", "Misconfigurations": [
            {"ID": "KSV-0001", "Severity": "HIGH", "Status": "FAIL", "CauseMetadata": {"StartLine": n, "EndLine": n, "Code": {"Lines": [{"Content": "  - image: nginx"}]}}} for n in starts]}])
    one = write(repo.root / "1.json", cfg(10))
    repo.decide(repo.load(one).findings[0])
    assert repo.gate(one).passed
    assert repo.gate(write(repo.root / "2.json", cfg(31))).passed           # moved
    assert not repo.gate(write(repo.root / "3.json", cfg(10, 20))).passed   # copied


# --------------------------------------------------------------------------- 7. what counts as fixed

def test_one_trivy_scan_does_not_fix_what_another_found(repo: Repo):
    fs = write(repo.root / "fs.json", trivy(".", [lock_result("package-lock.json", trivy_vuln(sev="LOW"))]))
    img = write(repo.root / "img.json", image("api:1", trivy_vuln("CVE-2024-1", "openssl", "3.0.11", "LOW")))
    config = write(repo.root / "cfg.json", trivy(".", [{"Target": "Dockerfile", "Class": "config", "MisconfSummary": {"Failures": 0}}], "repository"))
    other = write(repo.root / "docs.json", trivy("docs", [lock_result("package-lock.json")]))
    for scan in (fs, img, config, other):
        assert repo.gate(scan).fixed_items == []
        repo.record(scan)
    assert {r["status"] for r in repo.store.load_state()["findings"].values()} == {"active"}
    assert outcomes(repo.gate(fs)) == ["OPEN"]

    # Really gone, then really back.
    repo.record(write(repo.root / "fs2.json", trivy(".", [lock_result("package-lock.json")])), at="2026-12-12T00:00:00Z")
    rep = repo.gate(fs)
    assert outcomes(rep) == ["REGRESSED"] and not rep.passed


def test_a_rule_that_did_not_run_fixes_nothing(repo: Repo):
    write(repo.root / "app/b.py", SAFE)
    repo.record(semgrep(repo.root, "app/b.py", rules=["shell-true", "eval"]))
    repo.record(write(repo.root / "o.sarif", sarif("Semgrep OSS", [], ["eval"])))
    assert [r["status"] for r in repo.store.load_state()["findings"].values()] == ["active"]


def test_semgrep_login_state_does_not_change_the_scanner(repo: Repo):
    write(repo.root / "app/b.py", SAFE)
    repo.record(semgrep(repo.root, "app/b.py"))
    repo.record(write(repo.root / "o.sarif", sarif("Semgrep PRO", [], ["shell-true"])))
    assert [r["status"] for r in repo.store.load_state()["findings"].values()] == ["fixed"]


def test_coverage_follows_stripped_prefixes(tmp_path: Path):
    scan = write(tmp_path / "t.json", trivy("/src", [lock_result("package-lock.json", trivy_vuln())]))
    got = load_scan_set([scan], root=tmp_path / "elsewhere", strip_prefixes=["src/"])
    assert got.findings[0].target == "package-lock.json" and got.coverage[0].path_prefix == ""


# --------------------------------------------------------------------------- 8. severity

def test_unknown_severity_blocks_unless_opted_out(repo: Repo):
    scan = write(repo.root / "t.json", trivy(".", [lock_result("package-lock.json", trivy_vuln(sev="UNKNOWN"))]))
    assert main(["--root", str(repo.root), "check", str(scan), "--fail-on", "CRITICAL"]) == 1
    write(repo.store.dir / "config.yaml", "schema_version: 1\nblock_unknown_severity: false\n")
    assert main(["--root", str(repo.root), "check", str(scan), "--fail-on", "LOW"]) == 0
    write(repo.store.dir / "config.yaml", "schema_version: 1\nblock_unknown_severity: 'no'\n")
    assert main(["--root", str(repo.root), "check", str(scan)]) == 2


def test_sarif_without_a_level_means_warning(repo: Repo):
    res = hit("x.tf", 1, "a")
    del res["level"]
    assert repo.load(write(repo.root / "s.sarif", sarif("checkov", [res]))).findings[0].severity == Severity.MEDIUM


# --------------------------------------------------------------------------- 9. decisions

@pytest.mark.parametrize("lie", [{"rule_id": "CVE-1999-0001"}, {"package": "left-pad"}, {"target": "docs/package-lock.json"}])
def test_a_decision_that_describes_something_else_is_ignored(repo: Repo, lie: dict[str, str]):
    """A reviewer approves the readable fields; the fingerprint must not point somewhere else."""
    scan = write(repo.root / "t.json", trivy(".", [lock_result("package-lock.json", trivy_vuln())]))
    repo.decide(repo.load(scan).findings[0], **lie)
    rep = repo.gate(scan)
    assert not rep.passed and "was ignored because it names" in rep.items[0].note


def test_decide_refuses_to_record_something_nobody_can_review(repo: Repo, capsys: pytest.CaptureFixture[str]):
    write(repo.root / "app/b.py", SAFE)
    scan = semgrep(repo.root, "app/b.py")
    f = repo.load(scan).findings[0]
    decide = ["--root", str(repo.root), "decide", f.fingerprint, "--status", "not_affected", "--reason", "constant input"]
    assert main(decide) == 2 and "--save-last-scan" in capsys.readouterr().err
    assert main(["--root", str(repo.root), "check", str(scan), "--save-last-scan"]) == 1
    assert main(decide) == 2 and "expires_on" in capsys.readouterr().err
    assert main([*decide, "--expires", "2099-01-01"]) == 0
    saved = repo.store.load_decisions()[f.fingerprint]
    assert (saved.rule_id, saved.target, saved.category) == ("shell-true", "app/b.py", "sast")
    write(repo.store.decisions_path, f"schema_version: 1\ndecisions:\n  - fingerprint: {f.fingerprint}\n    status: not_affected\n    reason: x\n")
    assert "cannot tell what it approves" in " ".join(repo.store.validate_workspace()["warnings"])


def test_very_long_locations_still_match_their_decision(repo: Repo):
    scan = write(repo.root / "t.json", image("registry.example.com/" + "a" * 200, trivy_vuln(PkgPath="p/" * 60 + "package.json")))
    scan.write_text(scan.read_text().replace("os-pkgs", "lang-pkgs"))
    repo.decide(repo.load(scan).findings[0])
    assert repo.gate(scan).passed


def test_legacy_fingerprints_are_ignored_loudly(repo: Repo, capsys: pytest.CaptureFixture[str]):
    scan = write(repo.root / "t.json", trivy(".", [lock_result("package-lock.json", trivy_vuln())]))
    write(repo.store.decisions_path, "schema_version: 1\ndecisions:\n  - fingerprint: vg1_d330cdad517c\n    status: not_affected\n    reason: old\n")
    write(repo.store.state_path, {"schema_version": 1, "findings": {"vg1_d330cdad517c": {"status": "active", "scanner": "trivy", "severity": "HIGH"}}})
    root = ["--root", str(repo.root)]
    assert main([*root, "check", str(scan)]) == 1
    out = capsys.readouterr()
    assert "ignoring 2 vg1_ entries" in out.err and "FIXED: 0" in out.out
    assert main([*root, "validate"]) == 0 and "vexgate 0.1.0" in capsys.readouterr().out
    assert main([*root, "decide", "vg1_d330cdad517c", "--status", "fixed", "--reason", "x"]) == 2
    assert main([*root, "baseline", str(scan)]) == 0
    assert all(k.startswith("vg2_") for k in repo.store.load_state()["findings"])
    assert main([*root, "prune", "--apply"]) == 0 and repo.store.load_decisions() == {}


def test_prune_keeps_an_outdated_code_approval_until_it_is_reviewed_again(repo: Repo):
    approve_safe_code(repo)
    repo.record(repo.root / "semgrep.sarif")
    write(repo.root / "app/b.py", SAFE.replace("/tmp", "/var"))
    scan = semgrep(repo.root, "app/b.py")
    repo.record(scan)
    assert repo.store.prune_decisions(as_of=TODAY)["pruned_count"] == 0
    assert any("the approved code changed" in w for w in repo.store.validate_workspace(as_of=TODAY)["warnings"])
    repo.decide(repo.load(scan).findings[0])
    repo.record(scan)
    assert repo.store.prune_decisions(as_of=TODAY)["pruned_count"] == 1


# --------------------------------------------------------------------------- 10. VEX exports

def vex_repo(repo: Repo) -> tuple[Finding, Finding]:
    openssl = trivy_vuln("CVE-2024-1", "openssl", "3.0.11", PkgIdentifier={"PURL": "pkg:deb/debian/openssl@3.0.11?arch=amd64"})
    scans = [write(repo.root / f"{n}.json", image(f"{n}:1", openssl)) for n in ("api", "worker")]
    repo.record(*scans)
    api, worker = repo.load(*scans).findings
    return api, worker


def statuses(repo: Repo, **kw: Any) -> list[str]:
    decs, state = repo.store.load_decisions(as_of=TODAY), repo.store.load_state()
    ovx = [s["status"] for s in build_openvex(decs, state, as_of=TODAY, **kw)["statements"]]
    cdx = [v["analysis"]["state"] for v in build_cyclonedx_vex(decs, state, as_of=TODAY, **kw)["vulnerabilities"]]
    assert len(ovx) == len(cdx)
    return ovx


def test_not_affected_is_only_published_where_it_holds(repo: Repo):
    api, worker = vex_repo(repo)
    repo.decide(api)
    notes: list[str] = []
    assert statuses(repo, notes=notes) == [] and "still undecided in worker: os:debian-12" in notes[0]
    assert statuses(repo, scope="api") == ["not_affected"] and statuses(repo, scope="worker") == []
    repo.decide(worker, "accepted_risk", decided_at="2026-12-01T00:00:00Z")  # older, but more cautious
    assert statuses(repo) == ["affected"]
    repo.decide(worker)
    assert statuses(repo) == ["not_affected"]


def test_vex_never_invents_a_justification(repo: Repo):
    api, worker = vex_repo(repo)
    assert main(["--root", str(repo.root), "decide", api.fingerprint, "--status", "not_affected", "--reason", "Patched by vendor"]) == 0
    dec = {api.fingerprint: repo.store.load_decisions()[api.fingerprint]}
    assert dec[api.fingerprint].justification == ""
    (st,) = build_openvex(dec, repo.store.load_state(), scope="api")["statements"]
    assert "justification" not in st and st["impact_statement"] == "Patched by vendor"
    dec[api.fingerprint].justification = "vulnerable_code_cannot_be_controlled_by_adversary"
    (cdx,) = build_cyclonedx_vex(dec, repo.store.load_state(), scope="api")["vulnerabilities"]
    assert "justification" not in cdx["analysis"] and "cannot_be_controlled" in cdx["analysis"]["detail"]


# --------------------------------------------------------------------------- 11. persistence

def test_saved_scan_keeps_coverage_and_identity(repo: Repo):
    scan = write(repo.root / "t.json", image("api:1", trivy_vuln("CVE-2024-1", "x", "1.0", VendorIDs=[LODASH_GHSA])))
    got = repo.load(scan)
    repo.store.save_last_scan(got.findings, got.coverage)
    assert repo.store.load_last_scan() == got.findings
    assert repo.store.load_last_coverage() == got.coverage == [Coverage("trivy", "api", "", ("vuln",), None)]


def test_recording_the_same_scan_twice_changes_nothing(repo: Repo):
    write(repo.root / "app/b.py", SAFE)
    scan = semgrep(repo.root, "app/b.py")
    repo.record(scan)
    before = repo.store.state_path.read_text()
    repo.record(scan, at="2026-12-19T00:00:00Z")
    assert repo.store.state_path.read_text() == before


# --------------------------------------------------------------------------- 12. independent review

NARROW = [
    ("a.go", "package m\nfunc H(w W, r *R) map[string]interface{} {\n\tcmd := \"ls\"\n\tg.Go(func() error {\n\t\treturn run(cmd) // SINK\n\t})\n\treturn nil\n}\n", 'cmd := "ls"'),
    ("a.go", "package m\nfunc H() <-chan struct{} {\n\tcmd := \"ls\"\n\tgo func() {\n\t\trun(cmd) // SINK\n\t}()\n}\n", 'cmd := "ls"'),
    ("a.ts", "export async function h(q: Q): Promise<{ ok: boolean }> {\n  const cmd = 'ls';\n  xs.map((x) => {\n    exec(cmd); // SINK\n  });\n}\n", "const cmd"),
    ("a.js", "app.get('/', function ({query}, res) {\n  const cmd = 'ls';\n  xs.map((x) => {\n    exec(cmd); // SINK\n  });\n});\n", "const cmd"),
    ("a.js", "function record(req) {\n  const cmd = 'ls';\n  xs.map((x) => {\n    exec(cmd); // SINK\n  });\n}\n", "const cmd"),
    ("a.js", "function select(req) {\n  const cmd = 'ls';\n  xs.map((x) => {\n    exec(cmd); // SINK\n  });\n}\n", "const cmd"),
    ("a.cs", "class A {\n  void H<T>(T q)\n    where T : class\n  {\n    var cmd = \"ls\";\n    xs.ForEach(x => {\n      Run(cmd); // SINK\n    });\n  }\n}\n", "var cmd"),
    ("a.cs", "class A {\n  string P {\n    get {\n      var cmd = \"ls\";\n      xs.ForEach(x => {\n        Run(cmd); // SINK\n      });\n    }\n  }\n}\n", "var cmd"),
    ("a.cpp", "struct A {\n  A(int x) : a{x}, b{x} {\n    auto cmd = \"ls\";\n    each([&](int i) {\n      system(cmd); // SINK\n    });\n  }\n};\n", "auto cmd"),
    ("a.c", "struct item *find(struct list *l) {\n  char *cmd = \"ls\";\n  list_for_each(l) {\n    system(cmd); // SINK\n  }\n}\n", "char *cmd"),
    ("a.cpp", "template <class T> void h(T q) {\n  auto cmd = \"ls\";\n  FOREACH(x, xs) {\n    system(cmd); // SINK\n  }\n}\n", "auto cmd"),
    ("A.java", "class A {\n  void record(String q) {\n    String cmd = \"ls\";\n    go(new R() { public void run() {\n      exec(cmd); // SINK\n    } });\n  }\n}\n", "String cmd"),
    ("a.swift", "class A {\n  var p: Int {\n    let cmd = \"ls\"\n    each(xs, body: { (x: Int) -> Void in\n      run(cmd) // SINK\n    })\n    return 1\n  }\n}\n", "let cmd"),
    ("a.kt", "class A {\n  init {\n    val cmd = \"ls\"\n    each(fun(x: Int) {\n      run(cmd) // SINK\n    })\n  }\n}\n", "val cmd"),
    ("a.scala", "object A:\n  def h(q: String) =\n    val cmd = \"ls\"\n    xs.foreach(x => {\n      run(cmd) // SINK\n    })\n", "val cmd"),
    ("a.scala", "object A:\n  def h(q: String) =\n    val cmd = \"ls\"\n    withDb(q) {\n      run(cmd) // SINK\n    }\n", "val cmd"),
    # Code directly inside a block that is not recognised as anything:
    ("a.js", "if (DEBUG) {\n  const cmd = 'ls';\n  xs.map((x) => {\n    exec(cmd); // SINK\n  });\n}\n", "const cmd"),
    ("a.kt", "class A {\n  val p by lazy {\n    val cmd = \"ls\"\n    each(fun(x: Int) {\n      run(cmd) // SINK\n    })\n  }\n}\n", "val cmd"),
    # Found by comparing against tree-sitter on some 15,000 files from open-source projects:
    ("a.c", "int get(const char *n, const struct addrinfo *h) {\n  char *cmd = \"ls\";\n  LOOP(n) {\n    system(cmd); // SINK\n  }\n}\n", "char *cmd"),
    ("a.cs", "class A {\n  object Read(string q, object old) {\n    var cmd = \"ls\";\n    if (old == null) {\n      Run(cmd); // SINK\n    }\n  }\n}\n", "var cmd"),
    ("a.cs", "class A {\n  void B() =>\n    New(x => {\n      Run(x); // SINK\n    })\n    .With(\"tail\");\n}\n", '.With("tail")'),
    ("a.js", "const make = (cmd = 'ls') => ({\n  size: 1,\n  run() {\n    exec(cmd); // SINK\n  },\n});\n", "cmd = 'ls'"),
    ("a.js", "const make = (cmd = 'ls') =>\n  define({}, {\n    get() {\n      exec(cmd); // SINK\n    },\n  });\n", "cmd = 'ls'"),
    ("a.ts", "class A {\n  h(\n    q: Q & { raw?: R },\n    cmd = 'ls',\n  ): Promise<X> {\n    exec(cmd); // SINK\n  }\n}\n", "cmd = 'ls'"),
    ("a.swift", "class A {\n  /// Docs.\n  @available(iOS 13, *)\n  func b(s: String) {\n    run(s) // SINK\n  }\n}\n", "@available"),
    ("a.kt", "import x.*\n\n@Secured(\"x\")\n// why\nfun b(s: String) {\n  run(s) // SINK\n}\n", "@Secured"),
    ("a.kt", "class A {\n  constructor(q: String) : this(\n    q.apply {\n      run(q) // SINK\n    },\n    tail = 1,\n  )\n}\n", "tail = 1"),
    ("a.scala", "object A {\n  def b(s: String) =\n    if (s == \"\") {\n      run(s) // SINK\n    }\n    else tail(s)\n}\n", "else tail"),
    ("A.java", "class A {\n  /* unlike class B */ String p = \"\";\n  // the class handles\n  void h(String q) {\n    String cmd = \"ls\";\n    go(new R() { public void run() {\n      exec(cmd); // SINK\n    } });\n  }\n}\n", "String cmd"),
]


@pytest.mark.parametrize("name,src,needed", NARROW)
def test_context_is_never_narrower_than_the_outer_function(name: str, src: str, needed: str):
    line = next(i for i, ln in enumerate(src.split("\n"), 1) if "SINK" in ln)
    assert needed in enclosing_context(src, name, line)


@pytest.mark.parametrize("name,src,other", [
    (NARROW[0][0], NARROW[0][1] + "func Other() {}\n", "Other"),
    (NARROW[2][0], NARROW[2][1] + "function other() {}\n", "other"),
    (NARROW[3][0], NARROW[3][1] + "function other() {}\n", "other"),
    ("a.tsx", "function other() { return <p title={1} />; }\nexport function B(p) {\n  const c = p.q;\n  exec(c); // SINK\n  return <p>don't {c}</p>;\n}\n", "other"),
    ("a.cs", "class A {\n  string other = @\"\"\"{\"\"\";\n  string P { get { return Run(other_); // SINK\n  } }\n}\n", "string other"),
    ("a.dart", "var other = \'\'\'{ \" \'\'\';\nvoid b(s) {\n  run(s); // SINK\n}\n", "other"),
    ("a.swift", "var other = 1\nstruct V: View {\n  var body: some View {\n    run(1) // SINK\n  }\n}\n", "other"),
    ("a.rs", "fn other() {}\nimpl<'a> A<'a> {\n  fn b(&self) {\n    run(1); // SINK\n  }\n}\n", "other"),
])
def test_common_signatures_do_not_need_the_whole_file(name: str, src: str, other: str):
    line = next(i for i, ln in enumerate(src.split("\n"), 1) if "SINK" in ln)
    assert other not in enclosing_context(src, name, line)


def trivy_secret(line: int, match: str = 'a = "********************"') -> dict:
    return {"Target": "cfg.py", "Class": "secret", "Secrets": [{"RuleID": "aws-access-key-id", "Severity": "CRITICAL", "StartLine": line, "EndLine": line, "Match": match}]}


def test_deleted_secret_stays_open_in_trivy_json(repo: Repo):
    lock = lock_result("package-lock.json", trivy_vuln(sev="LOW"))
    repo.record(write(repo.root / "1.json", trivy(".", [lock, trivy_secret(1)])))
    rep = repo.gate(write(repo.root / "2.json", trivy(".", [lock])), fail_on=Severity.CRITICAL)
    assert not rep.passed and rep.blocking_items[0].finding.rule_id == "aws-access-key-id"
    # A scan that never looked for secrets must not close an approved one either.
    repo.decide(repo.load(repo.root / "1.json").findings[0], "not_affected")
    repo.record(repo.root / "2.json", at="2026-12-16T00:00:00Z")
    assert "REGRESSED" not in outcomes(repo.gate(repo.root / "1.json"))


def test_trivy_masked_secrets_are_identified_from_the_source(repo: Repo):
    write(repo.root / "cfg.py", f'a = "{KEY_A}"\n')
    one = write(repo.root / "1.json", trivy(".", [trivy_secret(1)]))
    f = repo.load(one).findings[0]
    assert f.identity == "value"
    repo.decide(f, "rotated")
    write(repo.root / "cfg.py", f'import os\n\na = "{KEY_A}"\n')
    assert repo.gate(write(repo.root / "2.json", trivy(".", [trivy_secret(3)]))).passed        # moved
    write(repo.root / "cfg.py", f'a = "{KEY_B}"\n')
    assert not repo.gate(one).passed                                                             # replaced
    write(repo.root / "cfg.py", "something else\n")
    assert repo.load(one).findings[0].identity == "line"                                         # stale scan


def grype_advisory(own: str, *related: str, sev: str = "High") -> dict:
    return {"vulnerability": {"id": own, "severity": sev}, "relatedVulnerabilities": [{"id": r} for r in related],
            "artifact": {"name": "openssl", "version": "1.0.2", "type": "rpm", "purl": "pkg:rpm/amzn/openssl@1.0.2"}}


def test_advisories_covering_several_cves_stay_separate(repo: Repo):
    def scan(name: str, *matches: dict) -> Path:
        return write(repo.root / name, {"descriptor": {"name": "grype"}, "distro": {"name": "amazon", "version": "2"},
                                        "source": {"type": "image", "target": {"userInput": "api:1"}}, "matches": list(matches)})
    low = scan("1.json", grype_advisory("ALAS-2024-1", "CVE-2024-1", "CVE-2024-2", sev="Low"))
    critical = scan("2.json", grype_advisory("ALAS-2024-9", "CVE-2024-1", "CVE-2024-3", sev="Critical"))
    single = scan("3.json", grype_advisory("CVE-2024-1", "CVE-2024-1", "CVE-2024-2"))
    other = scan("4.json", grype_advisory("CVE-2024-2", "CVE-2024-2"))
    repo.decide(repo.load(low).findings[0])
    repo.decide(repo.load(other).findings[0])
    assert not repo.gate(critical).passed and not repo.gate(single).passed
    # Recording one CVE must not swallow the history of another.
    repo.record(other)
    repo.record(scan("clean.json"), at="2026-12-16T00:00:00Z")
    repo.record(single, at="2026-12-17T00:00:00Z")
    assert outcomes(repo.gate(other)) == ["REGRESSED"]


def test_ambiguous_aliases_from_state_are_not_used(repo: Repo):
    both = write(repo.root / "t.json", trivy(".", [lock_result("package-lock.json", trivy_vuln("CVE-2024-1", VendorIDs=[LODASH_GHSA]), trivy_vuln("CVE-2024-2", VendorIDs=[LODASH_GHSA]))]))
    repo.record(both)
    write(repo.root / "package-lock.json", lockfile())
    assert repo.load(write(repo.root / "npm.json", npm_audit())).findings[0].rule_id == LODASH_GHSA


def test_a_failed_sarif_run_is_not_a_clean_scan(repo: Repo):
    bad = write(repo.root / "s.sarif", sarif("Semgrep", [], ["r"], invocations=[{"executionSuccessful": False}]))
    with pytest.raises(ValueError, match="did not finish successfully"):
        repo.load(bad)


def test_clean_grype_sarif_must_say_what_it_scanned(repo: Repo):
    msg = "A high vulnerability in apk package: musl, version 1.1.24-r9 was found in image python:3.9 at: /lib/apk/db/installed"
    found = write(repo.root / "1.sarif", sarif("grype", [{"ruleId": "CVE-2020-1-musl", "level": "error", "message": {"text": msg}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "python//lib/apk/db/installed"}}}]}]))
    clean = write(repo.root / "2.sarif", sarif("grype", [], ["CVE-2020-1-musl"]))
    with pytest.raises(ValueError, match="does not say what was scanned"):
        repo.load(clean)
    repo.record(found)
    repo.record(f"{clean}::python:3.10", at="2026-12-16T00:00:00Z")
    assert outcomes(repo.gate(found)) == ["REGRESSED"]


def test_history_stays_with_its_own_function(repo: Repo):
    def fn(name: str) -> str:
        return f"def {name}(x):\n    run(x, shell=True)\n\n"
    write(repo.root / "m.py", fn("a") + fn("b"))
    for f in repo.load(semgrep(repo.root, "m.py")).findings:
        repo.decide(f)
    repo.record(repo.root / "semgrep.sarif")
    write(repo.root / "m.py", fn("b"))
    repo.record(semgrep(repo.root, "m.py"), at="2026-12-16T00:00:00Z")
    write(repo.root / "m.py", fn("c") + fn("b"))
    by_line = {it.finding.line: it.outcome.value for it in repo.gate(semgrep(repo.root, "m.py")).items}
    assert by_line == {2: "NEW", 5: "SUPPRESSED"}


def k8s(*names: str, tag: str = "1") -> dict:
    return trivy(".", [{"Target": "k8s.yaml", "Class": "config", "Misconfigurations": [
        {"ID": "KSV-0001", "Severity": "LOW", "Status": "FAIL", "Message": f"Container '{n}' of Deployment 'api' should set x",
         "CauseMetadata": {"StartLine": 9 + 2 * i, "EndLine": 10 + 2 * i, "Code": {"Lines": [{"Content": f"  - name: {n}"}, {"Content": f"    image: reg/{n}:{tag}"}]}}} for i, n in enumerate(names)]}])


def test_a_different_container_is_new_not_regressed(repo: Repo):
    repo.record(write(repo.root / "1.json", k8s("a", "b")))
    repo.record(write(repo.root / "2.json", k8s("a")), at="2026-12-16T00:00:00Z")
    assert sorted(outcomes(repo.gate(write(repo.root / "3.json", k8s("a", "c"))))) == ["NEW", "OPEN"]
    assert sorted(outcomes(repo.gate(write(repo.root / "4.json", k8s("a", "b"))))) == ["OPEN", "REGRESSED"]


def test_deploying_a_new_image_tag_does_not_reopen_misconfig_decisions(repo: Repo):
    repo.decide(repo.load(write(repo.root / "1.json", k8s("a"))).findings[0])
    assert outcomes(repo.gate(write(repo.root / "2.json", k8s("a", tag="2")))) == ["SUPPRESSED"]


def test_replacements_are_not_existing_findings(repo: Repo):
    def bucket(name: str) -> dict:
        return trivy(".", [{"Target": "s3.tf", "Class": "config", "Misconfigurations": [{"ID": "AWS-0086", "Severity": "HIGH", "Status": "FAIL", "Message": "No public access block",
            "CauseMetadata": {"Resource": f"aws_s3_bucket.{name}", "StartLine": 1, "EndLine": 3, "Code": {"Lines": [{"Content": f'resource "aws_s3_bucket" "{name}" {{'}]}}}]}])
    repo.record(write(repo.root / "1.json", bucket("one")))
    assert repo.gate(repo.root / "1.json", allow_existing_open=True).passed
    assert not repo.gate(write(repo.root / "2.json", bucket("two")), allow_existing_open=True).passed
    # A masked secret on another line may be a different one, so it is not waved through either.
    repo.record(write(repo.root / "g.sarif", gitleaks((5, "REDACTED"))))
    rep = repo.gate(write(repo.root / "g.sarif", gitleaks((9, "REDACTED"))), allow_existing_open=True)
    assert outcomes(rep) == ["NEW"] and not rep.passed


def test_trivy_sarif_scope(repo: Repo):
    def tv(root: Path, *hits: tuple[str, str, str]) -> dict:
        doc = sarif("Trivy", [{"ruleId": r, "level": "error", "message": {"text": f"Package: lodash\nInstalled Version: 4.17.20\nSeverity: LOW" if tag == "vulnerability" else "Artifact: x\nSeverity: LOW"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": u, "uriBaseId": "ROOTPATH"}, "region": {"startLine": 1}}}]} for r, u, tag in hits], originalUriBaseIds={"ROOTPATH": {"uri": root.resolve().as_uri() + "/"}})
        doc["runs"][0]["tool"]["driver"]["rules"] = [{"id": r, "properties": {"tags": [tag, "security"]}} for r, _, tag in hits]
        return doc
    vuln, cfg = ("CVE-2024-1", "web/package-lock.json", "vulnerability"), ("DS-0002", "api/Dockerfile", "misconfiguration")
    adm = ("CVE-2024-1", "admin/package-lock.json", "vulnerability")
    everything = write(repo.root / "1.sarif", tv(repo.root, vuln, adm, cfg))
    repo.record(everything)
    repo.record(write(repo.root / "2.sarif", tv(repo.root / "web", ("CVE-2024-1", "package-lock.json", "vulnerability"))), at="2026-12-16T00:00:00Z")
    repo.record(write(repo.root / "3.sarif", tv(repo.root, vuln, adm)), at="2026-12-17T00:00:00Z")
    assert outcomes(repo.gate(everything)) == ["OPEN"] * 3


def test_epoch_versions_track_the_real_major_version(repo: Repo):
    scans = [write(repo.root / f"{i}.json", image("api:1", trivy_vuln("CVE-2024-1", "bind9", v))) for i, v in enumerate(("1:9.18.28-1", "1:9.20.0-1", "1:10.0.1-1"))]
    fps = [repo.load(x).findings[0].fingerprint for x in scans]
    assert fps[0] == fps[1] != fps[2]


def test_prefix_stripping_may_not_merge_two_files(repo: Repo):
    both = write(repo.root / "t.json", trivy(".", [lock_result("package-lock.json", trivy_vuln()), lock_result("src/package-lock.json", trivy_vuln())]))
    with pytest.raises(ValueError, match="strip_path_prefixes"):
        load_scan_set([both], root=repo.root, strip_prefixes=["src/"])
    # Also when the two are scanned separately but both exist in the checkout.
    for d in (".", "src"):
        write(repo.root / d / "package-lock.json", lockfile())
    only_src = write(repo.root / "u.json", trivy(".", [lock_result("src/package-lock.json", trivy_vuln())]))
    with pytest.raises(ValueError, match="strip_path_prefixes"):
        load_scan_set([only_src], root=repo.root, strip_prefixes=["src/"])
    # The intended use: a container mount at /src, next to a report with normal paths.
    mount = write(repo.root / "m.json", trivy("/src", [lock_result("package-lock.json", trivy_vuln())]))
    plain = write(repo.root / "p.json", trivy(".", [lock_result("package-lock.json", trivy_vuln())]))
    assert len(load_scan_set([mount, plain], root=repo.root, strip_prefixes=["src/"]).findings) == 1


def test_code_rules_about_secrets_still_need_a_deadline(repo: Repo):
    write(repo.root / "app/b.py", SAFE)
    line = '    cmd = "ls /tmp"'
    f = repo.load(write(repo.root / "s.sarif", sarif("Semgrep", [hit("app/b.py", 4, line, rule="hardcoded-jwt-secret")]))).findings[0]
    with pytest.raises(ValueError, match="requires an expires_on"):
        repo.decide(f, expires_on=None)


def test_sarif_results_that_only_carry_a_rule_index(repo: Repo):
    res = hit("x.py", 1, "a")
    del res["ruleId"], res["level"]
    doc = sarif("x", [{**res, "ruleIndex": 1}, {**res, "rule": {"index": 0}}])
    doc["runs"][0]["tool"]["driver"]["rules"] = [{"id": "low", "properties": {"security-severity": "2.0"}}, {"id": "bad", "properties": {"security-severity": "9.8"}}]
    assert [(f.rule_id, f.severity.value) for f in repo.load(write(repo.root / "s.sarif", doc)).findings] == [("bad", "CRITICAL"), ("low", "LOW")]


def test_truncated_trivy_blocks_are_read_from_the_source(repo: Repo):
    def block(last: str) -> Path:
        write(repo.root / "s.tf", f'resource "sg" "a" {{\n  x = 1\n  cidr = "{last}"\n}}\n')
        return write(repo.root / "t.json", trivy(".", [{"Target": "s.tf", "Class": "config", "Misconfigurations": [{"ID": "AWS-1", "Severity": "HIGH", "Status": "FAIL",
            "CauseMetadata": {"Resource": "sg.a", "StartLine": 1, "EndLine": 4, "Code": {"Lines": [{"Content": 'resource "sg" "a" {'}, {"Content": "", "Truncated": True}]}}}]}]))
    repo.decide(repo.load(block("10.0.0.0/8")).findings[0])
    assert repo.gate(repo.root / "t.json").passed
    assert not repo.gate(block("0.0.0.0/0")).passed


def test_empty_scan_file_names_itself(repo: Repo):
    with pytest.raises(ValueError, match=r"empty\.json"):
        repo.load(write(repo.root / "empty.json", ""))


def test_workflow_uses_the_exact_state_branch():
    root = Path(__file__).resolve().parent.parent
    wf = (root / "examples/workflows/complete-free-stack.yml").read_text(encoding="utf-8")
    assert "--heads origin vexgate-state" not in wf and "origin vexgate-state" not in wf
    assert "group: vexgate-state" in wf and "cancel-in-progress: false" in wf
    assert "INPUT_SCANS%" in (root / "action.yml").read_text(encoding="utf-8")


@pytest.mark.parametrize("name,safe,unsafe", [
    ("a.js", 'const cmd = "ls";\nif (items.some(x => x.ok)) {\n  exec(cmd); // SINK\n}\n',
     'const cmd = req.q;\nif (items.some(x => x.ok)) {\n  exec(cmd); // SINK\n}\n'),
    ("a.ts", 'const cmd = "ls";\nfor (const x of arr.filter(i => i > 0)) {\n  exec(cmd); // SINK\n}\n',
     'const cmd = req.q;\nfor (const x of arr.filter(i => i > 0)) {\n  exec(cmd); // SINK\n}\n'),
    ("a.js", 'const cmd = "ls";\nwhile (check(x => x.ready)) {\n  exec(cmd); // SINK\n}\n',
     'const cmd = req.q;\nwhile (check(x => x.ready)) {\n  exec(cmd); // SINK\n}\n'),
    ("a.js", 'const cmd = "ls";\nif (flag) {\n  const f = x => x + 1;\n} else {\n  exec(cmd); // SINK\n}\n',
     'const cmd = req.q;\nif (flag) {\n  const f = x => x + 1;\n} else {\n  exec(cmd); // SINK\n}\n'),
    ("a.js", 'const cmd = "ls"\nif (ok) foo(1)\nelse {\n  exec(cmd) // SINK\n}\n',
     'const cmd = req.q\nif (ok) foo(1)\nelse {\n  exec(cmd) // SINK\n}\n'),
    ("Program.cs", 'var cmd = "ls";\nif (items.Any(x => x.Ok)) {\n  Exec(cmd); // SINK\n}\n',
     'var cmd = req.Q;\nif (items.Any(x => x.Ok)) {\n  Exec(cmd); // SINK\n}\n'),
    ("main.cpp", 'const char* cmd = "ls";\nif constexpr (true) {\n  system(cmd); // SINK\n}\n',
     'const char* cmd = user_in;\nif constexpr (true) {\n  system(cmd); // SINK\n}\n'),
])
def test_control_blocks_with_arrows_else_and_cpp_constexpr_keep_outer_context(name: str, safe: str, unsafe: str):
    line = next(i for i, ln in enumerate(safe.split("\n"), 1) if "SINK" in ln)
    assert enclosing_context(safe, name, line) != enclosing_context(unsafe, name, line)


def test_decorated_class_with_arrow_and_arrow_returning_object_still_isolate():
    ts = '@guard(x => x.isAdmin)\nclass Api {\n  a() {\n    eval(x); // SINK\n  }\n  other() { return 1; }\n}\n'
    assert "other()" not in enclosing_context(ts, "api.ts", 4)
    js = 'function other() { return 1; }\nconst mk = (q) => ({ run() {\n  exec(q); // SINK\n} });\n'
    ctx = enclosing_context(js, "mk.js", 3)
    assert "const mk = (q)" in ctx and "other()" not in ctx


def test_vex_export_keeps_distinct_findings_without_purl_and_accurate_empty_warning(repo: Repo, capsys):
    decs = {
        "vg2_1111111111111111": Decision(
            fingerprint="vg2_1111111111111111", status=DecisionStatus.NOT_AFFECTED,
            rule_id="semgrep.sql-injection", target="a.py", category="sast",
            expires_on="2099-01-01", reason="Parameterized in a.py",
        ),
        "vg2_2222222222222222": Decision(
            fingerprint="vg2_2222222222222222", status=DecisionStatus.NOT_AFFECTED,
            rule_id="semgrep.sql-injection", target="b.py", category="sast",
            expires_on="2099-01-01", reason="Parameterized in b.py",
        ),
    }
    ov = build_openvex(decs, {"findings": {}}, include_all=True)
    cdx = build_cyclonedx_vex(decs, {"findings": {}}, include_all=True)
    assert len(ov["statements"]) == 2
    assert len(cdx["vulnerabilities"]) == 2

    repo.store.init()
    rc = main(["--root", str(repo.root), "export-vex", "--format", "cyclonedx"])
    assert rc == 0
    err = capsys.readouterr().err
    assert "CycloneDX" in err and "OpenVEX" not in err


def test_trivy_config_scan_with_active_secret_explains_not_in_this_scan(repo: Repo):
    repo.record(write(repo.root / "1.json", trivy(".", [trivy_secret(1)])))
    cfg = write(repo.root / "cfg.json", trivy(".", [{"Target": "Dockerfile", "Class": "config", "Misconfigurations": []}]))
    rep = repo.gate(cfg, fail_on=Severity.CRITICAL)
    assert not rep.passed and rep.blocking_items[0].finding.rule_id == "aws-access-key-id"
    assert "Not in this scan" in rep.blocking_items[0].note

