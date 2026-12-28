"""Optional Git-tracked policy guardrails loaded from `.vexgate/config.yaml`.

Fail-closed design: unknown keys, unsupported schema versions, invalid severities,
or non-positive TTL limits raise ValueError (CLI exit 2) so typos can never silently
disable policy enforcement.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import yaml

from vexgate.models import DecisionStatus, Severity

CONFIG_FILE = "config.yaml"
_ALLOWED_CONFIG_KEYS = {
    "schema_version",
    "fail_on",
    "block_unknown_severity",
    "warn_expiring_days",
    "require_owner",
    "max_expiry_days",
    "strip_path_prefixes",
    "allowed_statuses",
}
_VALID_MAX_EXPIRY_SEVS = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


@dataclass(frozen=True)
class PolicyConfig:
    """Repository-level policy guardrails for vexgate."""
    fail_on: Severity = Severity.HIGH
    block_unknown_severity: bool = True
    warn_expiring_days: int = 7
    require_owner: bool = False
    max_expiry_days: dict[str, int] = field(default_factory=dict)
    strip_path_prefixes: tuple[str, ...] = ()
    allowed_statuses: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "fail_on": self.fail_on.value,
            "block_unknown_severity": self.block_unknown_severity,
            "warn_expiring_days": self.warn_expiring_days,
            "require_owner": self.require_owner,
            "max_expiry_days": dict(self.max_expiry_days),
            "strip_path_prefixes": list(self.strip_path_prefixes),
            "allowed_statuses": list(self.allowed_statuses),
        }


def load_policy_config(vexgate_dir: Path) -> PolicyConfig:
    """Load and strictly validate `.vexgate/config.yaml` if present; otherwise return defaults."""
    path = vexgate_dir / CONFIG_FILE
    if not path.exists():
        return PolicyConfig()

    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    if loaded is None:
        return PolicyConfig()
    if not isinstance(loaded, dict):
        raise ValueError(f"Malformed {path}: expected a YAML mapping at root.")

    unknown = sorted(set(loaded.keys()) - _ALLOWED_CONFIG_KEYS)
    if unknown:
        raise ValueError(
            f"Unknown key(s) in {path}: {', '.join(unknown)}. "
            f"Allowed keys: {', '.join(sorted(_ALLOWED_CONFIG_KEYS))}."
        )

    schema_ver = loaded.get("schema_version", 1)
    if isinstance(schema_ver, bool) or schema_ver != 1:
        raise ValueError(f"Unsupported schema_version '{schema_ver}' in {path}; only 1 is supported.")

    fail_on = Severity.HIGH
    if "fail_on" in loaded and loaded["fail_on"] is not None:
        if not isinstance(loaded["fail_on"], str):
            raise ValueError(f"Invalid fail_on '{loaded['fail_on']}' in {path}: expected string.")
        fail_on = Severity.parse_threshold(loaded["fail_on"])

    block_unknown = loaded.get("block_unknown_severity", True)
    if not isinstance(block_unknown, bool):
        raise ValueError(f"Invalid block_unknown_severity '{block_unknown}' in {path}: expected boolean.")

    warn_days = loaded.get("warn_expiring_days", 7)
    if isinstance(warn_days, bool) or not isinstance(warn_days, int) or warn_days < 0 or warn_days > 3650:
        raise ValueError(f"Invalid warn_expiring_days '{warn_days}' in {path}: expected integer 0..3650.")

    req_owner = loaded.get("require_owner", False)
    if not isinstance(req_owner, bool):
        raise ValueError(f"Invalid require_owner '{req_owner}' in {path}: expected boolean.")

    max_expiry: dict[str, int] = {}
    if "max_expiry_days" in loaded and loaded["max_expiry_days"] is not None:
        raw_max = loaded["max_expiry_days"]
        if not isinstance(raw_max, dict):
            raise ValueError(f"Invalid max_expiry_days in {path}: expected severity -> positive int mapping.")
        for k, v in raw_max.items():
            sev_key = str(k).strip().upper()
            if sev_key not in _VALID_MAX_EXPIRY_SEVS:
                raise ValueError(
                    f"Invalid severity '{k}' in max_expiry_days ({path}). "
                    f"Must be one of: {', '.join(sorted(_VALID_MAX_EXPIRY_SEVS))}."
                )
            if isinstance(v, bool) or not isinstance(v, int) or v <= 0 or v > 3650:
                raise ValueError(
                    f"Invalid max_expiry_days.{sev_key}='{v}' in {path}: expected integer 1..3650."
                )
            max_expiry[sev_key] = v

    strip_prefixes: list[str] = []
    if "strip_path_prefixes" in loaded and loaded["strip_path_prefixes"] is not None:
        raw_strip = loaded["strip_path_prefixes"]
        if not isinstance(raw_strip, list) or not all(isinstance(x, str) for x in raw_strip):
            raise ValueError(f"Invalid strip_path_prefixes in {path}: expected list of strings.")
        strip_prefixes = [x.strip().replace("\\", "/").lstrip("/") for x in raw_strip if x.strip()]

    allowed_statuses: list[str] = []
    if "allowed_statuses" in loaded and loaded["allowed_statuses"] is not None:
        raw_st = loaded["allowed_statuses"]
        if not isinstance(raw_st, list) or not raw_st or not all(isinstance(s, str) for s in raw_st):
            raise ValueError(f"Invalid allowed_statuses in {path}: expected non-empty list of status strings.")
        valid_values = {s.value for s in DecisionStatus}
        for s in raw_st:
            sv = s.strip().lower()
            if sv not in valid_values:
                raise ValueError(f"Invalid status '{s}' in allowed_statuses ({path}).")
            if sv not in allowed_statuses:
                allowed_statuses.append(sv)

    return PolicyConfig(
        fail_on=fail_on,
        block_unknown_severity=block_unknown,
        warn_expiring_days=warn_days,
        require_owner=req_owner,
        max_expiry_days=max_expiry,
        strip_path_prefixes=tuple(strip_prefixes),
        allowed_statuses=tuple(allowed_statuses),
    )
