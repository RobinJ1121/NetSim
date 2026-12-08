"""Markdown rendering of a :class:`~netsim.analysis.Report`.

Ratios are computed here with integer arithmetic, so the output is as deterministic as the report.
"""

from collections.abc import Iterable, Sequence

from netsim.analysis.report import FlowWindow, Report, Window
from netsim.topology import format_duration

_NONE = "_None._"


def render_markdown(report: Report) -> str:
    """The report as a Markdown document (GitHub-flavoured tables)."""
    parts = [
        _header(report),
        _flows(report),
        _firewall(report),
        _attacks(report),
        _drops(report),
        _findings(report),
    ]
    return "\n\n".join(parts) + "\n"


def percent(num: int, den: int) -> str:
    """``num / den`` as a percentage with one decimal, rounded half up; ``-`` if ``den == 0``."""
    if den == 0:
        return "-"
    permille = (num * 1000 * 2 + den) // (den * 2)
    return f"{permille // 10}.{permille % 10} %"


def millis(ns: int | None) -> str:
    """ns as milliseconds with three decimals (rounded half up to whole µs)."""
    if ns is None:
        return "-"
    us = (ns + 500) // 1000
    return f"{us // 1000}.{us % 1000:03d} ms"


def _header(report: Report) -> str:
    lines = [
        f"# NetSim report: {_cell(report.scenario)}",
        "",
        f"Seed {report.seed} · duration {_duration(report.duration_ns)}"
        f" · evaluated at {format_duration(report.now_ns)}",
    ]
    if report.god_view:
        lines += ["", "> **God view:** at least one attack saw the full topology and ACLs."]
    return "\n".join(lines)


def _duration(ns: int | None) -> str:
    return "none (until idle)" if ns is None else format_duration(ns)


def _flows(report: Report) -> str:
    spans = {w.name: _span(w) for w in report.windows}
    rows = [
        [
            flow.flow,
            w.window,
            spans[w.window],
            str(w.sent),
            str(w.answered),
            str(w.late),
            str(w.lost),
            str(w.pending),
            _availability(w),
            millis(w.rtt_p50_ns),
            millis(w.rtt_p95_ns),
        ]
        for flow in report.flows
        for w in flow.windows
    ]
    header = ["Flow", "Window", "Time", "Sent", "Answered", "Late", "Lost", "Pending", "Availability"]
    table = _table([*header, "RTT p50", "RTT p95"], rows)
    note = "Availability = answered in time / decided (sent - pending)."
    return f"## Legitimate traffic\n\n{table}\n\n{note}"


def _firewall(report: Report) -> str:
    fw = report.firewall
    summary = "\n".join(
        [
            f"- Block rate: **{percent(fw.attack_denied, fw.attack_decisions)}**"
            f" ({fw.attack_denied} of {fw.attack_decisions} attack decisions denied)",
            f"- False positives (legit denied): **{fw.false_positives}**",
            f"- False negatives (attack permitted): **{fw.false_negatives}**",
        ]
    )
    rows = [
        [
            r.node,
            r.binding,
            "default" if r.rule_id is None else r.rule_id,
            r.action,
            str(r.hits.attack),
            str(r.hits.legit),
            str(r.hits.infra),
        ]
        for r in fw.rules
    ]
    table = _table(["Node", "Binding", "Rule", "Action", "Attack", "Legit", "Infra"], rows)
    unused = ", ".join(f"{u.node} {u.binding} rule {u.rule_id}" for u in fw.unused_rules) or "none"
    return f"## Firewall\n\n{summary}\n\n{table}\n\nUnused rules: {unused}"


def _attacks(report: Report) -> str:
    rows = [
        [
            a.id,
            a.plugin,
            a.view,
            f"{format_duration(a.start_ns)}-{format_duration(a.end_ns)}",
            str(a.sent),
            str(a.delivered),
            str(sum(d.count for d in a.drops)),
        ]
        for a in report.attacks
    ]
    table = _table(["Attack", "Plugin", "View", "Time", "Sent", "Delivered", "Dropped"], rows)
    drop_rows = [[a.id, d.node, d.reason, str(d.count)] for a in report.attacks for d in a.drops]
    drops = _table(["Attack", "Node", "Reason", "Count"], drop_rows)
    return f"## Attacks\n\n{table}\n\n### Attack drops\n\n{drops}"


def _drops(report: Report) -> str:
    counts: dict[tuple[str, str], dict[str, int]] = {}
    for d in report.drops:
        counts.setdefault((d.node, d.reason), {})[d.label_class] = d.count
    rows = [
        [node, reason, *(str(c.get(cls, 0)) for cls in ("attack", "legit", "infra"))]
        for (node, reason), c in counts.items()
    ]
    return "## Drops\n\n" + _table(["Node", "Reason", "Attack", "Legit", "Infra"], rows)


def _findings(report: Report) -> str:
    rows = [[format_duration(f.time_ns), f.attack, f.severity, f.title, f.detail] for f in report.findings]
    return "## Findings\n\n" + _table(["Time", "Attack", "Severity", "Title", "Detail"], rows)


def _span(w: Window) -> str:
    end = "end" if w.end_ns is None else format_duration(w.end_ns)
    return f"{format_duration(w.start_ns)}-{end}"


def _availability(w: FlowWindow) -> str:
    return percent(w.answered, w.sent - w.pending)


def _table(header: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    body = [_row(r) for r in rows]
    if not body:
        return _NONE
    return "\n".join([_row(header), _row(["---"] * len(header)), *body])


def _row(cells: Sequence[str]) -> str:
    return "| " + " | ".join(_cell(c) for c in cells) + " |"


def _cell(text: str) -> str:
    """Keep plugin-provided text from breaking the table."""
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")
