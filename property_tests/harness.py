"""Shared glue for property tests: scanner import bootstrap + registry."""
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List

SKILL_DIR = Path(__file__).resolve().parent.parent / "skills" / "dsh-skill-link-sentinel"
if str(SKILL_DIR) not in sys.path:
    sys.path.insert(0, str(SKILL_DIR))


@dataclass(frozen=True)
class Property:
    name: str
    fn: Callable[[], None]  # runs the @given body; raises on violation


def collect(module) -> List[Property]:
    return list(getattr(module, "PROPERTIES", []))
