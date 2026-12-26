"""Git-tracked storage for human decisions (decisions.yaml) and scan state memory (state.json).

Design rules:
  1. Automated scans NEVER overwrite or delete human decisions in decisions.yaml.
  2. Decisions are strictly validated on BOTH read (`load_decisions`) and write (`upsert_decision`).
  3. All writes are atomic (same-dir temp file + fsync + os.replace) and all dates use UTC.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any
import yaml

from vexgate.config import PolicyConfig, load_policy_config
from vexgate.models import (
    Decision,
    DecisionStatus,
    Finding,
    FindingCategory,
    OPENVEX_JUSTIFICATIONS,
    Severity,
)

DEFAULT_DIR_NAME = ".vexgate"
DECISIONS_FILE = "decisions.yaml"
STATE_FILE = "state.json"
LAST_SCAN_FILE = "last_scan.json"
GITIGNORE_FILE = ".gitignore"

_FINGERPRINT_RE = re.compile(r"^[A-Za-z0-9_.:-]{4,80}$")
MAX_REASON_LEN = 2000
MAX_OWNER_LEN = 120
_ALLOWED_DECISIONS_ROOT_KEYS = {"schema_version", "decisions"}
_ALLOWED_DECISION_ITEM_KEYS = {
    "fingerprint",
    "status",
    "reason",
    "rule_id",
    "target",
    "package",
    "category",
    "justification",
    "expires_on",
    "owner",
    "decided_at",
    "allow_regression",
}


def _require_optional_str(item: dict[str, Any], key: str, ctx: str, *, max_len: int | None = None) -> str:
    val = item.get(key)
    if val is None:
        return ""
    if not isinstance(val, str):
        raise ValueError(f"Invalid '{key}' in {ctx}: expected string, got {type(val).__name__}.")
    cleaned = val.strip()
    return cleaned[:max_len] if max_len is not None else cleaned


def _coerce_yaml_date_str(val: Any, key: str, ctx: str) -> str | None:
    if val is None:
        return None
    if isinstance(val, bool) or isinstance(val, datetime):
        raise ValueError(f"Invalid '{key}' in {ctx}: expected YYYY-MM-DD string, got {type(val).__name__}.")
    if isinstance(val, date):
        return val.isoformat()
    if isinstance(val, str):
        s = val.strip()
        return s if s else None
    raise ValueError(f"Invalid '{key}' in {ctx}: expected YYYY-MM-DD string, got {type(val).__name__}.")


def _coerce_yaml_timestamp_str(val: Any, key: str, ctx: str) -> str:
    if val is None:
        return ""
    if isinstance(val, bool):
        raise ValueError(f"Invalid '{key}' in {ctx}: expected ISO-8601 timestamp string, got bool.")
    if isinstance(val, datetime):
        dt = val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(val, date):
        return val.isoformat()
    if isinstance(val, str):
        return val.strip()[:40]
    raise ValueError(f"Invalid '{key}' in {ctx}: expected ISO-8601 timestamp string, got {type(val).__name__}.")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_today() -> date:
    return utc_now().date()


def _default_decided_at(as_of: date | None) -> str:
    now = utc_now()
    if as_of is not None and as_of != now.date():
        return datetime(
            as_of.year, as_of.month, as_of.day, now.hour, now.minute, now.second, tzinfo=timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


def today_iso() -> str:
    return utc_today().isoformat()


def parse_iso_date(val: str | None) -> date | None:
    if not val:
        return None
    s = str(val).strip()
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", s):
        raise ValueError(f"Invalid ISO date '{val}'. Expected strict YYYY-MM-DD.")
    return date.fromisoformat(s)


def parse_iso_timestamp(val: str | None) -> tuple[datetime | None, bool]:
    """Parse full ISO-8601 UTC timestamp or legacy YYYY-MM-DD date.

    Returns `(dt_utc, is_date_only)`.
    """
    if not val:
        return None, False
    s = str(val).strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", s):
        d = date.fromisoformat(s)
        return datetime(d.year, d.month, d.day, tzinfo=timezone.utc), True
    # Normalize trailing Z for Python 3.11+ fromisoformat
    norm = s[:-1] + "+00:00" if s.endswith("Z") else s
    dt = datetime.fromisoformat(norm)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt, False


def format_rfc3339(val: str | None, fallback: str | None = None) -> str:
    """Return a valid RFC 3339 UTC timestamp string (YYYY-MM-DDTHH:MM:SSZ)."""
    if not val:
        return fallback or utc_now_iso()
    dt, _ = parse_iso_timestamp(val)
    if dt is None:
        return fallback or utc_now_iso()
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_fingerprint(fp: Any) -> str:
    if not isinstance(fp, str):
        raise ValueError(f"Invalid fingerprint: expected string, got {type(fp).__name__}.")
    cleaned = fp.strip()
    if not _FINGERPRINT_RE.match(cleaned):
        raise ValueError(
            f"Invalid fingerprint '{cleaned}'. Expected 4-80 alphanumeric/underscore/dash characters (e.g. vg1_a1b2c3d4e5f6)."
        )
    return cleaned


def _atomic_write_text(path: Path, content: str) -> None:
    """Write text atomically via same-directory temp file + fsync + os.replace to prevent torn Git files."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def validate_decision(
    decision: Decision,
    *,
    policy: PolicyConfig | None = None,
    severity: Severity | None = None,
    as_of: date | None = None,
) -> Decision:
    """Strictly validate a Decision on both read and write (fail closed)."""
    decision.fingerprint = validate_fingerprint(decision.fingerprint)
    if not isinstance(decision.status, DecisionStatus):
        if not isinstance(decision.status, str):
            raise ValueError(f"Invalid status for {decision.fingerprint}: expected string.")
        decision.status = DecisionStatus(decision.status.strip().lower())

    if not isinstance(decision.reason, str):
        raise ValueError(f"Invalid reason for {decision.fingerprint}: expected string.")
    decision.reason = decision.reason.strip()
    if not decision.reason:
        raise ValueError(f"Decision for {decision.fingerprint} requires a non-empty reason.")
    if len(decision.reason) > MAX_REASON_LEN:
        raise ValueError(f"Decision reason for {decision.fingerprint} exceeds {MAX_REASON_LEN} characters.")

    if not isinstance(decision.owner, str):
        raise ValueError(f"Invalid owner for {decision.fingerprint}: expected string.")
    decision.owner = decision.owner.strip()
    if len(decision.owner) > MAX_OWNER_LEN:
        raise ValueError(f"Decision owner for {decision.fingerprint} exceeds {MAX_OWNER_LEN} characters.")

    if not isinstance(decision.allow_regression, bool):
        raise ValueError(f"Invalid allow_regression for {decision.fingerprint}: expected boolean.")

    if as_of is not None:
        today = as_of
        ref_now = datetime(as_of.year, as_of.month, as_of.day, 23, 59, 59, tzinfo=timezone.utc)
    else:
        ref_now = utc_now()
        today = ref_now.date()

    dec_dt: datetime | None = None
    if decision.decided_at:
        if not isinstance(decision.decided_at, str):
            raise ValueError(f"Invalid decided_at for {decision.fingerprint}: expected ISO-8601 string.")
        dec_dt, _ = parse_iso_timestamp(decision.decided_at)
        if dec_dt is not None and dec_dt > ref_now + timedelta(days=1):
            raise ValueError(
                f"Decision {decision.fingerprint} has future-dated decided_at '{decision.decided_at}' "
                f"(exceeds {today.isoformat()} + 1d UTC clock skew)."
            )

    if decision.status in (DecisionStatus.ACCEPTED_RISK, DecisionStatus.UNDER_INVESTIGATION):
        if not decision.expires_on:
            raise ValueError(
                f"{decision.status.value} decision for {decision.fingerprint} requires an explicit expires_on (YYYY-MM-DD)."
            )
        exp_date = parse_iso_date(decision.expires_on)
    elif decision.expires_on:
        exp_date = parse_iso_date(decision.expires_on)
    else:
        exp_date = None

    if decision.status == DecisionStatus.NOT_AFFECTED and decision.justification:
        if decision.justification not in OPENVEX_JUSTIFICATIONS:
            raise ValueError(
                f"Invalid OpenVEX justification '{decision.justification}' for {decision.fingerprint}. "
                f"Must be one of: {', '.join(OPENVEX_JUSTIFICATIONS)}"
            )

    if policy is not None:
        if policy.allowed_statuses and decision.status.value not in policy.allowed_statuses:
            raise ValueError(
                f"Decision status '{decision.status.value}' for {decision.fingerprint} is disallowed by .vexgate/config.yaml "
                f"(allowed: {', '.join(policy.allowed_statuses)})."
            )
        if policy.require_owner and not decision.owner:
            raise ValueError(
                f"Policy requires an explicit 'owner' for decision {decision.fingerprint} (.vexgate/config.yaml)."
            )
        if exp_date is not None and policy.max_expiry_days:
            sev_key = severity.value if severity and severity != Severity.UNKNOWN else None
            if sev_key is not None:
                max_days = policy.max_expiry_days.get(sev_key)
                sev_label = sev_key
            else:
                max_days = max(policy.max_expiry_days.values())
                sev_label = "UNKNOWN/max-policy"
            if max_days is not None:
                ref_date = dec_dt.date() if dec_dt else today
                pol_field = f"max_expiry_days.{sev_key}" if sev_key else "max_expiry_days (unknown severity)"
                if (exp_date - ref_date).days > max_days:
                    raise ValueError(
                        f"Decision {decision.fingerprint} ({sev_label}) expires_on {decision.expires_on} exceeds "
                        f"policy {pol_field} ({max_days}d from {ref_date.isoformat()})."
                    )
                if (exp_date - today).days > max_days:
                    raise ValueError(
                        f"Decision {decision.fingerprint} ({sev_label}) expires_on {decision.expires_on} exceeds "
                        f"policy {pol_field} ({max_days}d from {today.isoformat()})."
                    )

    return decision


class DecisionStore:
    """Manages .vexgate/decisions.yaml, .vexgate/state.json, .vexgate/config.yaml, and .vexgate/last_scan.json."""

    def __init__(self, root: str | Path = "."):
        self.root = Path(root)
        self.dir = self.root if self.root.name == DEFAULT_DIR_NAME else self.root / DEFAULT_DIR_NAME
        self.decisions_path = self.dir / DECISIONS_FILE
        self.state_path = self.dir / STATE_FILE
        self.last_scan_path = self.dir / LAST_SCAN_FILE
        self.gitignore_path = self.dir / GITIGNORE_FILE

    def init(self) -> Path:
        self.dir.mkdir(parents=True, exist_ok=True)
        if not self.decisions_path.exists():
            self.save_decisions({})
        if not self.state_path.exists():
            self.save_state({"schema_version": 1, "updated_at": utc_now_iso(), "findings": {}})
        if not self.gitignore_path.exists():
            _atomic_write_text(self.gitignore_path, "# Local-only raw scan cache (do not commit)\nlast_scan.json\n")
        return self.dir

    def load_policy(self) -> PolicyConfig:
        return load_policy_config(self.dir)

    # --- Human Decisions (decisions.yaml) ---

    def _severity_lookup(self, extra_findings: list[Finding] | None = None) -> dict[str, Severity]:
        out: dict[str, Severity] = {}
        if self.state_path.exists():
            # Fail closed on corrupt state.json rather than silently skipping severity-based TTL enforcement
            st = self.load_state()
            for fp, rec in (st.get("findings") or {}).items():
                if isinstance(rec, dict) and rec.get("severity"):
                    out[str(fp)] = Severity.parse(rec.get("severity"))
        for f in extra_findings or []:
            out[f.fingerprint] = f.severity
        return out

    def _parse_decisions_file(
        self,
        *,
        policy: PolicyConfig,
        sev_map: dict[str, Severity],
        as_of: date | None = None,
        collect_all: bool = False,
    ) -> tuple[dict[str, Decision], list[str]]:
        if not self.decisions_path.exists():
            return {}, []
        loaded = yaml.safe_load(self.decisions_path.read_text(encoding="utf-8"))
        if loaded is None:
            return {}, []
        if not isinstance(loaded, dict):
            raise ValueError(f"Malformed {self.decisions_path}: expected YAML mapping at root.")

        unknown_root = sorted(set(loaded.keys()) - _ALLOWED_DECISIONS_ROOT_KEYS)
        if unknown_root:
            raise ValueError(
                f"Unknown top-level key(s) in {self.decisions_path}: {', '.join(unknown_root)}. "
                f"Allowed keys: {', '.join(sorted(_ALLOWED_DECISIONS_ROOT_KEYS))}."
            )

        schema_ver = loaded.get("schema_version", 1)
        if isinstance(schema_ver, bool) or schema_ver != 1:
            raise ValueError(
                f"Unsupported schema_version '{schema_ver}' in {self.decisions_path}; only 1 is supported."
            )

        entries = loaded.get("decisions")
        if entries is None:
            return {}, []
        if not isinstance(entries, list):
            raise ValueError(f"Malformed {self.decisions_path}: 'decisions' must be a list.")

        out: dict[str, Decision] = {}
        errors: list[str] = []
        for idx, item in enumerate(entries):
            ctx = f"entry #{idx + 1} in {self.decisions_path}"
            try:
                if not isinstance(item, dict):
                    raise ValueError(f"Malformed {ctx}: expected mapping.")
                unknown_keys = sorted(set(item.keys()) - _ALLOWED_DECISION_ITEM_KEYS)
                if unknown_keys:
                    raise ValueError(
                        f"Unknown key(s) in {ctx}: {', '.join(unknown_keys)}. "
                        f"Allowed keys: {', '.join(sorted(_ALLOWED_DECISION_ITEM_KEYS))}."
                    )
                if "fingerprint" not in item or item.get("fingerprint") is None:
                    raise ValueError(f"Entry #{idx + 1} in {self.decisions_path} is missing required 'fingerprint'.")
                fp = validate_fingerprint(item["fingerprint"])
                if fp in out:
                    raise ValueError(f"Duplicate fingerprint '{fp}' in {self.decisions_path}.")

                raw_status = item.get("status")
                if not isinstance(raw_status, str) or not raw_status.strip():
                    raise ValueError(
                        f"Entry #{idx + 1} ({fp}) in {self.decisions_path} is missing or has non-string 'status'."
                    )
                try:
                    status = DecisionStatus(raw_status.strip().lower())
                except ValueError as exc:
                    raise ValueError(f"Invalid status '{raw_status}' for {fp} in {self.decisions_path}.") from exc

                allow_reg_raw = item.get("allow_regression", False)
                if allow_reg_raw is None:
                    allow_reg = False
                elif isinstance(allow_reg_raw, bool):
                    allow_reg = allow_reg_raw
                else:
                    raise ValueError(f"Invalid allow_regression for {fp}: expected boolean, got {type(allow_reg_raw).__name__}.")

                dec = Decision(
                    fingerprint=fp,
                    status=status,
                    reason=_require_optional_str(item, "reason", ctx),
                    rule_id=_require_optional_str(item, "rule_id", ctx, max_len=120),
                    target=_require_optional_str(item, "target", ctx, max_len=240),
                    package=_require_optional_str(item, "package", ctx, max_len=120),
                    category=_require_optional_str(item, "category", ctx, max_len=32),
                    justification=_require_optional_str(item, "justification", ctx),
                    expires_on=_coerce_yaml_date_str(item.get("expires_on"), "expires_on", ctx),
                    owner=_require_optional_str(item, "owner", ctx),
                    decided_at=_coerce_yaml_timestamp_str(item.get("decided_at"), "decided_at", ctx),
                    allow_regression=allow_reg,
                )
                validate_decision(dec, policy=policy, severity=sev_map.get(fp), as_of=as_of)
                out[dec.fingerprint] = dec
            except Exception as exc:
                if collect_all:
                    errors.append(str(exc))
                else:
                    raise
        return out, errors

    def load_decisions(
        self,
        *,
        policy: PolicyConfig | None = None,
        extra_findings: list[Finding] | None = None,
        as_of: date | None = None,
    ) -> dict[str, Decision]:
        pol = policy if policy is not None else self.load_policy()
        sev_map = self._severity_lookup(extra_findings) if pol.max_expiry_days else {}
        out, _ = self._parse_decisions_file(policy=pol, sev_map=sev_map, as_of=as_of, collect_all=False)
        return out

    def save_decisions(self, decisions: dict[str, Decision]) -> None:
        ordered = [decisions[k].to_dict() for k in sorted(decisions.keys())]
        header = (
            "# vexgate human security decisions (commit this file to Git).\n"
            "# Rescans NEVER overwrite entries here. Use `vexgate decide` or `vexgate ui` to edit.\n"
        )
        payload = {"schema_version": 1, "decisions": ordered}
        body = yaml.safe_dump(payload, sort_keys=False, allow_unicode=True, width=110)
        _atomic_write_text(self.decisions_path, header + body)

    def upsert_decision(
        self,
        decision: Decision,
        *,
        policy: PolicyConfig | None = None,
        severity: Severity | None = None,
        as_of: date | None = None,
    ) -> Decision:
        pol = policy if policy is not None else self.load_policy()
        if not decision.decided_at:
            decision.decided_at = _default_decided_at(as_of)
        sev = severity or self._severity_lookup().get(decision.fingerprint)
        validate_decision(decision, policy=pol, severity=sev, as_of=as_of)
        decisions = self.load_decisions(policy=pol, as_of=as_of)
        decisions[decision.fingerprint] = decision
        self.save_decisions(decisions)
        return decision

    def upsert_decisions_bulk(
        self,
        new_decisions: list[Decision],
        *,
        policy: PolicyConfig | None = None,
        severities: dict[str, Severity] | None = None,
        as_of: date | None = None,
    ) -> list[Decision]:
        """Atomically validate ALL decisions first, then write decisions.yaml once (all-or-nothing)."""
        if not new_decisions:
            raise ValueError("Bulk decision requires at least one finding.")
        pol = policy if policy is not None else self.load_policy()
        sev_map = self._severity_lookup()
        if severities:
            sev_map.update(severities)
        ts = _default_decided_at(as_of)
        validated: list[Decision] = []
        for dec in new_decisions:
            if not dec.decided_at:
                dec.decided_at = ts
            validate_decision(dec, policy=pol, severity=sev_map.get(dec.fingerprint), as_of=as_of)
            validated.append(dec)
        decisions = self.load_decisions(policy=pol, as_of=as_of)
        for dec in validated:
            decisions[dec.fingerprint] = dec
        self.save_decisions(decisions)
        return validated

    def remove_decision(self, fingerprint: str, *, as_of: date | None = None) -> bool:
        fp = validate_fingerprint(fingerprint)
        decisions = self.load_decisions(as_of=as_of)
        if fp not in decisions:
            return False
        del decisions[fp]
        self.save_decisions(decisions)
        return True

    # --- Scan State Memory (state.json) ---

    def load_state(self) -> dict[str, Any]:
        if not self.state_path.exists():
            return {"schema_version": 1, "updated_at": "", "findings": {}}
        loaded = json.loads(self.state_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError(f"Malformed {self.state_path}: expected JSON object.")
        st_ver = loaded.get("schema_version", 1)
        if isinstance(st_ver, bool) or st_ver != 1:
            raise ValueError(f"Unsupported schema_version '{st_ver}' in {self.state_path}; only 1 is supported.")
        if "findings" in loaded and not isinstance(loaded["findings"], dict):
            raise ValueError(f"Malformed {self.state_path}: 'findings' must be an object.")
        return loaded

    def save_state(self, state: dict[str, Any]) -> None:
        _atomic_write_text(self.state_path, json.dumps(state, indent=2, sort_keys=True) + "\n")

    @staticmethod
    def _semantic_state_snapshot(findings_map: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        """Strip volatile `last_seen` timestamps to detect true state changes (prevents no-op Git churn)."""
        snap: dict[str, dict[str, Any]] = {}
        for fp, rec in sorted(findings_map.items()):
            snap[fp] = {k: v for k, v in rec.items() if k != "last_seen"}
        return snap

    def update_state_from_scan(
        self,
        findings: list[Finding],
        timestamp: str | None = None,
        *,
        active_scanners: set[str] | None = None,
        prune_missing_scanners: bool = False,
    ) -> dict[str, Any]:
        """Update state.json from a scan with per-scanner fixed scoping, regression lock, and no-op write guard."""
        ts = timestamp or utc_now_iso()
        state = self.load_state()
        old_known: dict[str, dict[str, Any]] = dict(state.get("findings") or {})
        before_snap = self._semantic_state_snapshot(old_known)

        known: dict[str, dict[str, Any]] = {fp: dict(rec) for fp, rec in old_known.items()}
        scanners_ran = set(active_scanners or set()) | {f.scanner for f in findings}
        seen_fps: set[str] = set()

        for f in findings:
            seen_fps.add(f.fingerprint)
            prev = known.get(f.fingerprint)
            if prev is None:
                known[f.fingerprint] = {
                    "fingerprint": f.fingerprint,
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "scanner": f.scanner,
                    "category": f.category.value,
                    "target": f.target,
                    "package": f.package,
                    "installed_version": f.installed_version,
                    "fixed_version": f.fixed_version,
                    "purl": f.purl,
                    "help_uri": f.help_uri,
                    "status": "active",
                    "first_seen": ts,
                    "last_seen": ts,
                    "fixed_at": None,
                }
            else:
                prev_status = prev.get("status")
                # Preserve regression lock if previously fixed or already regressed!
                new_status = "regressed" if prev_status in ("fixed", "regressed") else "active"
                prev.update({
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "scanner": f.scanner,
                    "category": f.category.value,
                    "target": f.target,
                    "package": f.package,
                    "installed_version": f.installed_version,
                    "fixed_version": f.fixed_version,
                    "purl": f.purl,
                    "help_uri": f.help_uri,
                    "status": new_status,
                    "last_seen": ts,
                })
                if prev_status == "fixed":
                    prev["regressed_at"] = ts

        # Only transition previously active/regressed findings to `fixed` if their scanner actually ran
        for fp, rec in known.items():
            if fp not in seen_fps and rec.get("status") in ("active", "regressed"):
                rec_scanner = rec.get("scanner", "")
                if prune_missing_scanners or (rec_scanner in scanners_ran):
                    rec["status"] = "fixed"
                    rec["fixed_at"] = ts
                    rec.pop("regressed_at", None)

        after_snap = self._semantic_state_snapshot(known)
        if before_snap == after_snap and self.state_path.exists():
            return state  # Deterministic no-op: avoid meaningless Git diff churn

        new_state = {
            "schema_version": 1,
            "updated_at": ts,
            "findings": known,
        }
        self.save_state(new_state)
        return new_state

    # --- Workspace Validation & Pruning ---

    def validate_workspace(self, *, as_of: date | None = None) -> dict[str, Any]:
        """Validate config.yaml, decisions.yaml, and state.json without requiring scan files."""
        today = as_of or utc_today()
        errors: list[str] = []
        warnings: list[str] = []
        policy = PolicyConfig()
        try:
            policy = self.load_policy()
        except Exception as exc:
            errors.append(str(exc))

        state: dict[str, Any] = {"findings": {}}
        sev_map: dict[str, Severity] = {}
        try:
            state = self.load_state()
            for fp, rec in (state.get("findings") or {}).items():
                if isinstance(rec, dict) and rec.get("severity"):
                    sev_map[str(fp)] = Severity.parse(rec.get("severity"))
        except Exception as exc:
            errors.append(str(exc))

        decisions: dict[str, Decision] = {}
        try:
            decisions, dec_errors = self._parse_decisions_file(
                policy=policy,
                sev_map=sev_map,
                as_of=as_of,
                collect_all=True,
            )
            errors.extend(dec_errors)
        except Exception as exc:
            errors.append(str(exc))

        known = state.get("findings") or {}
        for fp, dec in sorted(decisions.items()):
            if dec.expires_on:
                exp = parse_iso_date(dec.expires_on)
                if exp and exp < today:
                    warnings.append(f"Decision {fp} ({dec.rule_id or dec.status.value}) expired on {dec.expires_on}.")
            if known and fp not in known:
                warnings.append(f"Decision {fp} ({dec.rule_id or 'unknown'}) is not present in state.json (orphan candidate).")

        return {
            "valid": len(errors) == 0,
            "decisions_count": len(decisions),
            "state_findings_count": len(known),
            "errors": errors,
            "warnings": warnings,
        }

    def prune_decisions(
        self,
        *,
        older_than_days: int = 30,
        apply: bool = False,
        as_of: date | None = None,
    ) -> dict[str, Any]:
        """Identify (and with apply=True, remove) stale decisions for long-fixed or untracked findings."""
        today = as_of or utc_today()
        cutoff = today - timedelta(days=older_than_days)
        decisions = self.load_decisions(as_of=as_of)
        known = (self.load_state().get("findings") or {})
        if not known:
            raise ValueError(
                f"Cannot prune decisions: {self.state_path} has no baseline findings. "
                "Run `vexgate baseline <scan>` first so active decisions are not treated as orphaned."
            )

        candidates: list[dict[str, Any]] = []
        kept: dict[str, Decision] = {}
        for fp, dec in sorted(decisions.items()):
            rec = known.get(fp)
            if rec is None:
                candidates.append({
                    "fingerprint": fp,
                    "rule_id": dec.rule_id,
                    "status": dec.status.value,
                    "reason": "untracked/orphaned (not in state.json)",
                })
                continue
            st = rec.get("status")
            if st in ("active", "regressed"):
                kept[fp] = dec
                continue
            if st == "fixed":
                fixed_dt, _ = parse_iso_timestamp(rec.get("fixed_at"))
                if fixed_dt is not None and fixed_dt.date() <= cutoff:
                    candidates.append({
                        "fingerprint": fp,
                        "rule_id": dec.rule_id or rec.get("rule_id", ""),
                        "status": dec.status.value,
                        "fixed_at": rec.get("fixed_at"),
                        "reason": f"fixed >{older_than_days}d ago ({rec.get('fixed_at')})",
                    })
                    continue
            kept[fp] = dec

        if apply and candidates:
            self.save_decisions(kept)

        return {
            "applied": apply and len(candidates) > 0,
            "older_than_days": older_than_days,
            "pruned_count": len(candidates),
            "remaining_count": len(kept),
            "candidates": candidates,
        }

    # --- Local Scan Cache (last_scan.json — gitignored) ---

    def save_last_scan(self, findings: list[Finding]) -> None:
        payload = {
            "saved_at": utc_now_iso(),
            "findings": [f.to_dict() for f in findings],
        }
        _atomic_write_text(self.last_scan_path, json.dumps(payload, indent=2) + "\n")

    def load_last_scan(self) -> list[Finding]:
        if not self.last_scan_path.exists():
            return []
        raw = json.loads(self.last_scan_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return []
        out: list[Finding] = []
        for d in raw.get("findings") or []:
            if not isinstance(d, dict) or not d.get("fingerprint") or not d.get("rule_id"):
                continue
            out.append(
                Finding(
                    fingerprint=str(d["fingerprint"]),
                    rule_id=str(d["rule_id"]),
                    title=str(d.get("title", d["rule_id"])),
                    severity=Severity.parse(d.get("severity")),
                    scanner=str(d.get("scanner", "sarif")),
                    target=str(d.get("target", "unknown")),
                    category=FindingCategory.parse(d.get("category")),
                    package=str(d.get("package", "")),
                    installed_version=str(d.get("installed_version", "")),
                    fixed_version=str(d.get("fixed_version", "")),
                    purl=str(d.get("purl", "")),
                    line=d.get("line") if isinstance(d.get("line"), int) else None,
                    message=str(d.get("message", "")),
                    help_uri=str(d.get("help_uri", "")),
                )
            )
        return out
