"""Metrics aggregation and report building."""

from netsim.analysis.markdown import render_markdown
from netsim.analysis.metrics import Metrics, attack_windows, label_class
from netsim.analysis.report import (
    AttackReport,
    DropCount,
    Finding,
    FirewallReport,
    FlowReport,
    FlowWindow,
    LabelCounts,
    LabelledDropCount,
    Report,
    RuleHits,
    RuleRef,
    Window,
)

__all__ = [
    "AttackReport",
    "DropCount",
    "Finding",
    "FirewallReport",
    "FlowReport",
    "FlowWindow",
    "LabelCounts",
    "LabelledDropCount",
    "Metrics",
    "Report",
    "RuleHits",
    "RuleRef",
    "Window",
    "attack_windows",
    "label_class",
    "render_markdown",
]
