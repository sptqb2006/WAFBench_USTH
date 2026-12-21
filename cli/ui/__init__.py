"""Shared Rich terminal presentation helpers for WAFBench CLI."""

from cli.ui.renderables import (
    build_lab_header,
    build_metrics_summary_panel,
    build_three_state_table,
    build_three_tier_inspector,
    render_ascii_donut_chart,
)
from cli.ui.sanitizers import PLACEHOLDER_PATTERN, format_rule_list, safe_str
from cli.ui.theme import (
    ASCII_BOX,
    BADGE_BLOCKED,
    BADGE_DEAD,
    BADGE_FAIL,
    BADGE_INCONCLUSIVE,
    BADGE_INVALID,
    BADGE_OK,
    BADGE_PASSED,
    BADGE_READY,
    BADGE_WAIT,
    DEFAULT_BOX,
    WAFBENCH_THEME,
)

__all__ = [
    "WAFBENCH_THEME",
    "DEFAULT_BOX",
    "ASCII_BOX",
    "BADGE_OK",
    "BADGE_FAIL",
    "BADGE_INVALID",
    "BADGE_INCONCLUSIVE",
    "BADGE_BLOCKED",
    "BADGE_PASSED",
    "BADGE_READY",
    "BADGE_WAIT",
    "BADGE_DEAD",
    "PLACEHOLDER_PATTERN",
    "safe_str",
    "format_rule_list",
    "build_lab_header",
    "build_three_state_table",
    "build_three_tier_inspector",
    "build_metrics_summary_panel",
    "render_ascii_donut_chart",
]
