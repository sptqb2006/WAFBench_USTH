"""
WAFBench Terminal UI Views Package.

Exports the 5 active Textual views mounted by WAFBenchTUI:
- PostingStudioView / StudioView (View 1: Request Studio & 3-Tier Evidence Workbench)
- OverviewMatrixView (View 2: Three-State Execution Matrix & Metrics Summary)
- CanaryView / CanaryResetView (View 3: Live Canary Verification & Fast Reset Gate)
- RuleExclusionView (View 4: C0 Baseline vs C1 Exclusions Regression View)
- LocalQAAblationView (View 5: Local QA & 4-Tier Methodology Ablation)
"""

from tui.views.canary import CanaryResetView, CanaryView
from tui.views.exclusions import RuleExclusionView
from tui.views.local_qa import LocalQAAblationView
from tui.views.matrix import OverviewMatrixView
from tui.views.studio import PostingStudioView, StudioView

__all__ = [
    "PostingStudioView",
    "StudioView",
    "OverviewMatrixView",
    "CanaryView",
    "CanaryResetView",
    "RuleExclusionView",
    "LocalQAAblationView",
]
