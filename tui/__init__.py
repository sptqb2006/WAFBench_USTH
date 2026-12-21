"""WAFBench Textual TUI package (reuses shared Rich helpers from cli.ui)."""

from cli.ui import (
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
    PLACEHOLDER_PATTERN,
    WAFBENCH_THEME,
    build_lab_header,
    build_metrics_summary_panel,
    build_three_state_table,
    build_three_tier_inspector,
    format_rule_list,
    render_ascii_donut_chart,
    safe_str,
)


def __getattr__(name: str):
    if name == "WAFBenchTUI":
        from tui.app import WAFBenchTUI
        return WAFBenchTUI
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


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
    "WAFBenchTUI",
]
