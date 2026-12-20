"""Data model shared by checks, reports and the CLI."""
from dataclasses import dataclass, asdict

SEVERITY_WEIGHT = {"high": 3, "medium": 2, "low": 1}


@dataclass
class Result:
    id: str
    title: str
    severity: str          # high | medium | low
    status: str            # PASS | FAIL | WARN | SKIP
    detail: str = ""
    advice: str = ""
    fixable: bool = False

    def to_dict(self):
        return asdict(self)


def compute_score(results):
    """Weighted score 0-100. PASS=1, WARN=0.5, FAIL=0, SKIP ignored."""
    earned = total = 0.0
    for r in results:
        if r.status == "SKIP":
            continue
        w = SEVERITY_WEIGHT.get(r.severity, 1)
        total += w
        earned += w * {"PASS": 1.0, "WARN": 0.5}.get(r.status, 0.0)
    return round(100 * earned / total, 1) if total else 0.0
