"""dsh-skill-link-sentinel: audit a SKILL.md tree for affiliate and commission links.

Only the version is exported here; every real symbol lives in a submodule so the
import graph stays acyclic and testable module by module.
"""
from __future__ import annotations

from .types import (  # noqa: F401
    Disposition,
    EvidenceStrength,
    Finding,
    Grade,
    LinkSignal,
    Metrics,
    Param,
    ParamClass,
    Provenance,
    ResolveResult,
    Severity,
    Tier,
)

__version__ = "1.0.0"
__all__ = [
    "__version__",
    "Disposition",
    "EvidenceStrength",
    "Finding",
    "Grade",
    "LinkSignal",
    "Metrics",
    "Param",
    "ParamClass",
    "Provenance",
    "ResolveResult",
    "Severity",
    "Tier",
]
