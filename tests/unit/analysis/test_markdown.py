from textwrap import dedent

import pytest

from netsim.analysis import (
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
    render_markdown,
)
from netsim.analysis.markdown import millis, percent

S = 1_000_000_000


def flow_window(window: str, sent: int, answered: int, lost: int, pending: int = 0) -> FlowWindow:
    rtt = None if answered == 0 else 5_012_345
    return FlowWindow.model_validate(
        {
            "window": window,
            "sent": sent,
            "answered": answered,
            "late": 0,
            "lost": lost,
            "pending": pending,
            "rtt_p50_ns": rtt,
            "rtt_p95_ns": rtt,
        }
    )


def sample(*, god_view: bool = False) -> Report:
    return Report(
        scenario="mvp-dos",
        seed=42,
        duration_ns=4 * S,
        now_ns=4 * S,
        god_view=god_view,
        windows=[
            Window(name="before", start_ns=0, end_ns=S),
            Window(name="during", start_ns=S, end_ns=2 * S),
            Window(name="after", start_ns=2 * S, end_ns=None),
        ],
        flows=[
            FlowReport(
                flow="web",
                windows=[
                    flow_window("before", 50, 50, 0),
                    flow_window("during", 50, 2, 48),
                    flow_window("after", 100, 49, 1, pending=50),
                ],
            )
        ],
        firewall=FirewallReport(
            rules=[
                RuleHits(
                    node="fw1",
                    binding="outside.in",
                    rule_id="900",
                    action="permit",
                    hits=LabelCounts(attack=7973, legit=200),
                ),
                RuleHits(
                    node="fw1", binding="outside.in", rule_id=None, action="deny", hits=LabelCounts(infra=3)
                ),
            ],
            unused_rules=[RuleRef(node="fw1", binding="outside.in", rule_id="901")],
            false_positives=0,
            false_negatives=7973,
            attack_denied=0,
            attack_decisions=7973,
        ),
        attacks=[
            AttackReport(
                id="udp_flood",
                plugin="udp_flood",
                view="god" if god_view else "realistic",
                start_ns=S,
                end_ns=2 * S,
                sent=7999,
                delivered=162,
                drops=[
                    DropCount(node="attacker", reason="arp_queue_full", count=26),
                    DropCount(node="server", reason="cpu_queue_full", count=7811),
                ],
            )
        ],
        drops=[
            LabelledDropCount(node="attacker", reason="arp_queue_full", label_class="attack", count=26),
            LabelledDropCount(node="server", reason="cpu_queue_full", label_class="attack", count=7811),
            LabelledDropCount(node="server", reason="cpu_queue_full", label_class="legit", count=48),
        ],
        findings=[
            Finding(
                time_ns=2 * S, attack="udp_flood", severity="info", title="UDP flood sent", detail="a | b"
            )
        ],
    )


EXPECTED = dedent(
    """\
    # NetSim report: mvp-dos

    Seed 42 · duration 4s · evaluated at 4s

    ## Legitimate traffic

    | Flow | Window | Time | Sent | Answered | Late | Lost | Pending | Availability | RTT p50 | RTT p95 |
    | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
    | web | before | 0s-1s | 50 | 50 | 0 | 0 | 0 | 100.0 % | 5.012 ms | 5.012 ms |
    | web | during | 1s-2s | 50 | 2 | 0 | 48 | 0 | 4.0 % | 5.012 ms | 5.012 ms |
    | web | after | 2s-end | 100 | 49 | 0 | 1 | 50 | 98.0 % | 5.012 ms | 5.012 ms |

    Availability = answered in time / decided (sent - pending).

    ## Firewall

    - Block rate: **0.0 %** (0 of 7973 attack decisions denied)
    - False positives (legit denied): **0**
    - False negatives (attack permitted): **7973**

    | Node | Binding | Rule | Action | Attack | Legit | Infra |
    | --- | --- | --- | --- | --- | --- | --- |
    | fw1 | outside.in | 900 | permit | 7973 | 200 | 0 |
    | fw1 | outside.in | default | deny | 0 | 0 | 3 |

    Unused rules: fw1 outside.in rule 901

    ## Attacks

    | Attack | Plugin | View | Time | Sent | Delivered | Dropped |
    | --- | --- | --- | --- | --- | --- | --- |
    | udp_flood | udp_flood | realistic | 1s-2s | 7999 | 162 | 7837 |

    ### Attack drops

    | Attack | Node | Reason | Count |
    | --- | --- | --- | --- |
    | udp_flood | attacker | arp_queue_full | 26 |
    | udp_flood | server | cpu_queue_full | 7811 |

    ## Drops

    | Node | Reason | Attack | Legit | Infra |
    | --- | --- | --- | --- | --- |
    | attacker | arp_queue_full | 26 | 0 | 0 |
    | server | cpu_queue_full | 7811 | 48 | 0 |

    ## Findings

    | Time | Attack | Severity | Title | Detail |
    | --- | --- | --- | --- | --- |
    | 2s | udp_flood | info | UDP flood sent | a \\| b |
    """
)


def test_snapshot() -> None:
    assert render_markdown(sample()) == EXPECTED


def test_god_view_is_marked() -> None:
    assert "> **God view:**" in render_markdown(sample(god_view=True))
    assert "God view" not in render_markdown(sample())


def test_empty_sections() -> None:
    report = sample().model_copy(update={"attacks": [], "drops": [], "findings": []})
    text = render_markdown(report)
    assert "## Findings\n\n_None._\n" in text
    assert "### Attack drops\n\n_None._" in text


@pytest.mark.parametrize(
    ("num", "den", "expected"),
    [(1, 1, "100.0 %"), (0, 5, "0.0 %"), (1, 3, "33.3 %"), (2, 3, "66.7 %"), (1, 2000, "0.1 %"), (1, 0, "-")],
)
def test_percent(num: int, den: int, expected: str) -> None:
    assert percent(num, den) == expected


@pytest.mark.parametrize(
    ("ns", "expected"),
    [
        (None, "-"),
        (0, "0.000 ms"),
        (5_012_345, "5.012 ms"),
        (499, "0.000 ms"),
        (500, "0.001 ms"),
        (67 * 10**6, "67.000 ms"),
    ],
)
def test_millis(ns: int | None, expected: str) -> None:
    assert millis(ns) == expected
