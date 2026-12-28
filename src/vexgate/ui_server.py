"""Zero-dependency local HTTP server (`127.0.0.1` loopback by default) for `vexgate ui`.

Security controls enforced on the local server:
  1. Loopback-only binding by default (`127.0.0.1`, `localhost`, `::1`); non-loopback requires
     explicit `--allow-remote` (and `--public-host` when binding wildcard `0.0.0.0` / `::`).
  2. IPv6 support via AF_INET6 socket selection when binding `::1` or IPv6 addresses.
  3. Anti-DNS-rebinding `Host` header validation on every request.
  4. Per-session 256-bit cryptographic CSRF token (`X-Vexgate-Token` checked via `secrets.compare_digest`)
     plus `Origin` validation and `threading.Lock` serialization on all mutating endpoints.
  5. Strict `64 KB` request body cap (`413`), `Content-Type: application/json` (`415`), and
     server-side finding metadata lookup (never trusting spoofed client `rule_id`/`target`).
  6. Per-response 128-bit CSP `nonce` (zero `script-src 'unsafe-inline'`, zero external fonts/network).
"""
from __future__ import annotations

from datetime import date
import html as html_lib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import sys
import threading
from typing import Any
from urllib.parse import unquote
import yaml

from vexgate.cyclonedx import build_cyclonedx_vex
from vexgate.engine import evaluate_gate, render_markdown
from vexgate.models import Coverage, Decision, DecisionStatus, Finding, Severity
from vexgate.openvex import build_openvex
from vexgate.store import DecisionStore
from vexgate.ui_assets import render_html

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_POST_BYTES = 65_536  # 64 KB cap for single & bulk decision payloads
MAX_BULK_ITEMS = 500


def _is_wildcard_host(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    if not h:
        return True
    try:
        return ipaddress.ip_address(h).is_unspecified
    except ValueError:
        return False


def _is_ipv6_host(host: str) -> bool:
    h = host.strip("[]")
    try:
        return ipaddress.ip_address(h).version == 6
    except ValueError:
        return False


def _build_csp(nonce: str | None = None) -> str:
    script_src = f"'nonce-{nonce}'" if nonce else "'none'"
    return (
        "default-src 'none'; "
        f"script-src {script_src}; "
        "style-src 'unsafe-inline'; "
        "font-src 'none'; "
        "img-src data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'; "
        "form-action 'none'"
    )


class _ThreadingHTTPServerV6(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def create_ui_server(
    store: DecisionStore,
    findings: list[Finding],
    *,
    fail_on: Severity = Severity.HIGH,
    allow_existing_open: bool = False,
    as_of: date | None = None,
    warn_expiring_days: int = 7,
    coverage: list[Coverage] | None = None,
    host: str = "127.0.0.1",
    port: int = 8787,
    allow_remote: bool = False,
    public_host: str | None = None,
    repo_label: str | None = None,
    csrf_token: str | None = None,
) -> tuple[ThreadingHTTPServer, str]:
    """Create a hardened ThreadingHTTPServer instance and return `(server, csrf_token)`."""
    norm_host = host.strip().lower().strip("[]")
    if not allow_remote and norm_host not in LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing to bind vexgate ui to non-loopback host '{host}' without --allow-remote."
        )
    if allow_remote and _is_wildcard_host(norm_host) and not (public_host and public_host.strip()):
        raise ValueError(
            f"Refusing to bind vexgate ui to wildcard host '{host}' without explicit --public-host <hostname>."
        )

    token = csrf_token or secrets.token_urlsafe(32)
    label = (repo_label or str(Path(store.root).resolve().name)).strip() or "workspace"
    write_lock = threading.Lock()

    def _current_report():
        policy = store.load_policy()
        return evaluate_gate(
            findings,
            store.load_decisions(policy=policy, extra_findings=findings, as_of=as_of),
            store.load_state(),
            fail_on=fail_on,
            allow_existing_open=allow_existing_open,
            as_of=as_of,
            warn_expiring_days=warn_expiring_days,
            coverage=coverage,
            block_unknown_severity=policy.block_unknown_severity,
        )

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _allowed_hosts(self) -> set[str]:
            bound_port = self.server.server_address[1]
            hosts = {
                f"127.0.0.1:{bound_port}",
                f"localhost:{bound_port}",
                f"[::1]:{bound_port}",
            }
            if bound_port == 80:
                hosts.update({"127.0.0.1", "localhost", "[::1]"})
            if allow_remote:
                if norm_host not in LOOPBACK_HOSTS and not _is_wildcard_host(norm_host):
                    h_fmt = f"[{norm_host}]" if ":" in norm_host else norm_host
                    hosts.add(f"{h_fmt}:{bound_port}")
                    if bound_port in (80, 443):
                        hosts.add(h_fmt)
                if public_host:
                    ph = public_host.strip().lower()
                    hosts.add(ph)
                    if ":" not in ph:
                        hosts.add(f"{ph}:{bound_port}")
            return hosts

        def _check_host(self) -> bool:
            """Block DNS-rebinding attacks where an attacker domain resolves to 127.0.0.1."""
            req_host = (self.headers.get("Host") or "").strip().lower()
            if req_host not in self._allowed_hosts():
                self._send(403, b'{"error":"forbidden host header"}', "application/json")
                return False
            return True

        def _check_mutation_auth(self) -> bool:
            """Verify Host, Origin (if present), and constant-time X-Vexgate-Token CSRF header."""
            if not self._check_host():
                return False
            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin:
                allowed_origins = set()
                for h in self._allowed_hosts():
                    allowed_origins.add(f"http://{h}")
                    if allow_remote:
                        allowed_origins.add(f"https://{h}")
                if origin not in allowed_origins:
                    self._send(403, b'{"error":"cross-origin request blocked"}', "application/json")
                    return False
            provided = self.headers.get("X-Vexgate-Token") or ""
            if not provided or not secrets.compare_digest(provided, token):
                self._send(403, b'{"error":"missing or invalid CSRF token"}', "application/json")
                return False
            return True

        def _send(
            self,
            code: int,
            body: bytes,
            content_type: str,
            extra_headers: dict[str, str] | None = None,
            csp_nonce: str | None = None,
        ) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Content-Security-Policy", _build_csp(csp_nonce))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any] | None:
            ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                self._send(415, b'{"error":"Content-Type must be application/json"}', "application/json")
                return None
            try:
                length = int(self.headers.get("Content-Length", "-1"))
            except ValueError:
                self._send(400, b'{"error":"invalid Content-Length"}', "application/json")
                return None
            if length <= 0 or length > MAX_POST_BYTES:
                self._send(413, b'{"error":"payload empty or exceeds 64 KB limit"}', "application/json")
                return None
            try:
                raw = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception as exc:
                self._send(400, json.dumps({"error": f"Invalid JSON: {exc}"}).encode("utf-8"), "application/json")
                return None
            if not isinstance(raw, dict):
                self._send(400, b'{"error":"Expected JSON object body."}', "application/json")
                return None
            return raw

        def _opt_str(self, raw: dict[str, Any], key: str, *, max_len: int | None = None) -> str:
            val = raw.get(key)
            if val is None:
                return ""
            if not isinstance(val, str):
                raise ValueError(f"{key} must be a string.")
            cleaned = val.strip()
            return cleaned[:max_len] if max_len is not None else cleaned

        def _build_decision_from_payload(
            self, fp_val: Any, raw: dict[str, Any], findings_by_fp: dict[str, Finding]
        ) -> tuple[Decision, Severity | None]:
            if not isinstance(fp_val, str) or not fp_val.strip():
                raise ValueError("fingerprint must be a non-empty string.")
            fp = fp_val.strip()
            status_val = raw.get("status")
            if not isinstance(status_val, str) or not status_val.strip():
                raise ValueError("status must be a non-empty string.")
            status = DecisionStatus(status_val.strip().lower())

            allow_reg_raw = raw.get("allow_regression", False)
            if allow_reg_raw is None:
                allow_reg = False
            elif isinstance(allow_reg_raw, bool):
                allow_reg = allow_reg_raw
            else:
                raise ValueError("allow_regression must be a boolean.")

            # Always prefer server-side finding metadata so client cannot spoof rule_id/target/package
            known_f = findings_by_fp.get(fp)
            rule_id = known_f.rule_id if known_f else self._opt_str(raw, "rule_id", max_len=120)
            target = known_f.location if known_f else self._opt_str(raw, "target", max_len=240)
            package = known_f.package if known_f else self._opt_str(raw, "package", max_len=120)
            category = known_f.category.value if known_f else ""
            sev = known_f.severity if known_f else None

            exp_val = self._opt_str(raw, "expires_on")
            expires_on = exp_val if exp_val else None
            reason_val = self._opt_str(raw, "reason")
            owner_val = self._opt_str(raw, "owner")
            just_val = self._opt_str(raw, "justification") if status == DecisionStatus.NOT_AFFECTED else ""

            dec = Decision(
                fingerprint=fp,
                status=status,
                reason=reason_val,
                rule_id=rule_id,
                target=target,
                package=package,
                category=category,
                justification=just_val,
                expires_on=expires_on,
                owner=owner_val,
                allow_regression=allow_reg,
            )
            return dec, sev

        def do_GET(self) -> None:
            if not self._check_host():
                return
            path = self.path.split("?", 1)[0]
            try:
                if path in ("/", "/index.html"):
                    nonce = secrets.token_urlsafe(16)
                    with write_lock:
                        rep = _current_report()
                        pol = store.load_policy()
                    html = render_html(
                        rep,
                        interactive=True,
                        repo_label=label,
                        csrf_token=token,
                        script_nonce=nonce,
                        policy=pol,
                    )
                    self._send(200, html.encode("utf-8"), "text/html; charset=utf-8", csp_nonce=nonce)
                    return
                if path == "/api/report":
                    with write_lock:
                        body = json.dumps(_current_report().to_dict()).encode("utf-8")
                    self._send(200, body, "application/json")
                    return
                if path == "/api/openvex":
                    with write_lock:
                        vex = build_openvex(
                            store.load_decisions(as_of=as_of),
                            store.load_state(),
                            last_scan=findings,
                            as_of=as_of,
                        )
                    body = (json.dumps(vex, indent=2) + "\n").encode("utf-8")
                    self._send(
                        200,
                        body,
                        "application/json",
                        {"Content-Disposition": 'attachment; filename="vex.json"'},
                    )
                    return
                if path == "/api/cyclonedx":
                    with write_lock:
                        cdx = build_cyclonedx_vex(
                            store.load_decisions(as_of=as_of),
                            store.load_state(),
                            last_scan=findings,
                            as_of=as_of,
                        )
                    body = (json.dumps(cdx, indent=2) + "\n").encode("utf-8")
                    self._send(
                        200,
                        body,
                        "application/json",
                        {"Content-Disposition": 'attachment; filename="vex.cdx.json"'},
                    )
                    return
                if path == "/api/markdown":
                    with write_lock:
                        md = render_markdown(_current_report())
                    self._send(
                        200,
                        md.encode("utf-8"),
                        "text/markdown; charset=utf-8",
                        {"Content-Disposition": 'attachment; filename="vexgate-report.md"'},
                    )
                    return
                self._send(404, b'{"error":"not found"}', "application/json")
            except (ValueError, OSError, yaml.YAMLError, json.JSONDecodeError) as exc:
                if path.startswith("/api/"):
                    body = json.dumps({"error": f"Workspace error: {exc}"}).encode("utf-8")
                    self._send(500, body, "application/json")
                else:
                    msg = html_lib.escape(str(exc))
                    err_html = (
                        "<!doctype html><html lang='en'><head><meta charset='utf-8'/>"
                        "<title>vexgate workspace error</title></head>"
                        "<body style='font-family:system-ui,sans-serif;max-width:720px;margin:48px auto;padding:0 20px;background:#fffcf0;color:#100f0f'>"
                        "<h1 style='color:#af3029'>vexgate workspace validation error</h1>"
                        f"<p>Could not load <code>.vexgate/</code> files cleanly. Fix the issue below and reload:</p>"
                        f"<pre style='background:#f2f0e5;padding:14px;border:1px solid #dad8ce;white-space:pre-wrap'>{msg}</pre>"
                        "</body></html>"
                    )
                    self._send(500, err_html.encode("utf-8"), "text/html; charset=utf-8")

        def do_POST(self) -> None:
            if not self._check_mutation_auth():
                return
            path = self.path.split("?", 1)[0]
            if path not in ("/api/decide", "/api/decide/bulk"):
                self._send(404, b'{"error":"not found"}', "application/json")
                return
            raw = self._read_json_body()
            if raw is None:
                return

            try:
                with write_lock:
                    policy = store.load_policy()
                    # The report also lists deleted secrets, which are not part of the scan itself.
                    shown = {it.finding.fingerprint: it.finding for it in _current_report().items}
                    if path == "/api/decide":
                        dec, sev = self._build_decision_from_payload(raw.get("fingerprint"), raw, shown)
                        store.upsert_decision(dec, policy=policy, severity=sev, as_of=as_of)
                    else:
                        fps = raw.get("fingerprints")
                        if not isinstance(fps, list) or not fps:
                            raise ValueError("fingerprints must be a non-empty list of strings.")
                        if len(fps) > MAX_BULK_ITEMS:
                            raise ValueError(f"Bulk triage supports at most {MAX_BULK_ITEMS} findings per request.")
                        decs: list[Decision] = []
                        sevs: dict[str, Severity] = {}
                        for fp_val in fps:
                            dec, sev = self._build_decision_from_payload(fp_val, raw, shown)
                            decs.append(dec)
                            if sev is not None:
                                sevs[dec.fingerprint] = sev
                        store.upsert_decisions_bulk(decs, policy=policy, severities=sevs, as_of=as_of)
                    rep = _current_report()
                body = json.dumps({"ok": True, "report": rep.to_dict()}).encode("utf-8")
                self._send(200, body, "application/json")
            except Exception as exc:
                body = json.dumps({"error": str(exc)}).encode("utf-8")
                self._send(400, body, "application/json")

        def do_DELETE(self) -> None:
            if not self._check_mutation_auth():
                return
            path = self.path.split("?", 1)[0]
            if not path.startswith("/api/decide/"):
                self._send(404, b'{"error":"not found"}', "application/json")
                return
            try:
                fp = unquote(path.removeprefix("/api/decide/")).strip()
                with write_lock:
                    store.remove_decision(fp, as_of=as_of)
                    rep = _current_report()
                body = json.dumps({"ok": True, "report": rep.to_dict()}).encode("utf-8")
                self._send(200, body, "application/json")
            except Exception as exc:
                body = json.dumps({"error": str(exc)}).encode("utf-8")
                self._send(400, body, "application/json")

    server_cls = _ThreadingHTTPServerV6 if _is_ipv6_host(norm_host) else ThreadingHTTPServer
    server = server_cls((norm_host, port), Handler)
    return server, token


def serve_ui(
    store: DecisionStore,
    findings: list[Finding],
    *,
    fail_on: Severity = Severity.HIGH,
    allow_existing_open: bool = False,
    as_of: date | None = None,
    warn_expiring_days: int = 7,
    coverage: list[Coverage] | None = None,
    host: str = "127.0.0.1",
    port: int = 8787,
    allow_remote: bool = False,
    public_host: str | None = None,
    repo_label: str | None = None,
) -> None:
    """Start local interactive Decision Desk UI writing directly to `.vexgate/decisions.yaml`."""
    server, _ = create_ui_server(
        store,
        findings,
        fail_on=fail_on,
        allow_existing_open=allow_existing_open,
        as_of=as_of,
        warn_expiring_days=warn_expiring_days,
        coverage=coverage,
        host=host,
        port=port,
        allow_remote=allow_remote,
        public_host=public_host,
        repo_label=repo_label,
    )
    norm_host = host.strip().lower().strip("[]")
    bound_port = server.server_address[1]
    disp_host = f"[{norm_host}]" if ":" in norm_host else norm_host
    if allow_remote and norm_host not in LOOPBACK_HOSTS:
        print(
            "WARNING: serving unencrypted HTTP on non-loopback interface. "
            "Use a trusted VPN or TLS reverse proxy.",
            file=sys.stderr,
        )
    print(f"vexgate decision desk listening on http://{disp_host}:{bound_port}  (Ctrl+C to stop)")
    print(f"Editing decisions in: {store.decisions_path}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
