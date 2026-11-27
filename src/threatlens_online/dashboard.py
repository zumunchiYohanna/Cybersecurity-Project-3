"""Presentation contracts for the account-scoped online dashboard."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class FindingCounts:
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0


@dataclass(frozen=True)
class AssessmentActivity:
    name: str
    status: str
    completed_at: str
    findings_count: int
    assessment_id: str | None = None


@dataclass(frozen=True)
class DashboardSnapshot:
    is_demo: bool
    assessment_count: int
    latest_activity: str | None
    finding_counts: FindingCounts
    recent_activity: tuple[AssessmentActivity, ...]
    completed_assessment_count: int = 0
    findings_count: int = 0


DashboardSnapshotProvider = Callable[[int], DashboardSnapshot | None]


def no_dashboard_snapshot(_user_id: int) -> DashboardSnapshot | None:
    return None
