"""vexgate — Git-native decision memory, OpenVEX/CycloneDX VEX generator, and fail-closed regression gate."""
from __future__ import annotations

__version__ = "0.1.0"

from vexgate.config import PolicyConfig, load_policy_config
from vexgate.cyclonedx import build_cyclonedx_vex, write_cyclonedx_vex
from vexgate.engine import evaluate_gate, render_markdown
from vexgate.models import (
    OPENVEX_JUSTIFICATIONS,
    Decision,
    DecisionStatus,
    EvaluatedFinding,
    Finding,
    FindingCategory,
    FindingOutcome,
    GateReport,
    Severity,
)
from vexgate.openvex import build_openvex, write_openvex
from vexgate.parsers import detect_and_parse, detect_and_parse_with_meta, load_scans, load_scans_with_meta, make_fingerprint
from vexgate.store import DecisionStore, validate_decision

__all__ = [
    "__version__",
    "OPENVEX_JUSTIFICATIONS",
    "Decision",
    "DecisionStatus",
    "DecisionStore",
    "EvaluatedFinding",
    "Finding",
    "FindingCategory",
    "FindingOutcome",
    "GateReport",
    "PolicyConfig",
    "Severity",
    "build_cyclonedx_vex",
    "build_openvex",
    "detect_and_parse",
    "detect_and_parse_with_meta",
    "evaluate_gate",
    "load_policy_config",
    "load_scans",
    "load_scans_with_meta",
    "make_fingerprint",
    "render_markdown",
    "validate_decision",
    "write_cyclonedx_vex",
    "write_openvex",
]
