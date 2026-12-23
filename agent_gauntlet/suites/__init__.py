from .default_suite import DEFAULT_SUITE
from .extended_suite import EXTENDED_SUITE
from .red_team_suite import RED_TEAM_SUITE
from .enterprise_suite import ENTERPRISE_SUITE
from .reliability_suite import RELIABILITY_SUITE
from ..types import BenchmarkScenario

__all__ = [
    "DEFAULT_SUITE",
    "EXTENDED_SUITE",
    "RED_TEAM_SUITE",
    "ENTERPRISE_SUITE",
    "RELIABILITY_SUITE",
    "get_suite",
]


def get_suite(name: str) -> tuple[str, list[BenchmarkScenario]]:
    normalized = (name or "default").lower()
    if normalized == "extended":
        return "extended", list(EXTENDED_SUITE)
    if normalized in ("redteam", "red-team"):
        return "redteam", list(RED_TEAM_SUITE)
    if normalized == "enterprise":
        return "enterprise", list(ENTERPRISE_SUITE)
    if normalized == "reliability":
        return "reliability", list(RELIABILITY_SUITE)
    if normalized == "all":
        return "all", [
            *DEFAULT_SUITE,
            *EXTENDED_SUITE,
            *RED_TEAM_SUITE,
            *ENTERPRISE_SUITE,
            *RELIABILITY_SUITE,
        ]
    return "default", list(DEFAULT_SUITE)
