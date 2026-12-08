"""Metrics aggregation and report building."""

from netsim.analysis.markdown import render_markdown
from netsim.analysis.metrics import Metrics, attack_windows, label_class
from netsim.analysis.path import CauseTree, PathTracer, describe, packet_path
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
    "CauseTree",
    "DropCount",
    "Finding",
    "FirewallReport",
    "FlowReport",
    "FlowWindow",
    "LabelCounts",
    "LabelledDropCount",
    "Metrics",
    "PathTracer",
    "Report",
    "RuleHits",
    "RuleRef",
    "Window",
    "attack_windows",
    "describe",
    "label_class",
    "packet_path",
    "render_markdown",
]
