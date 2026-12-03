# NetSim report: mvp-dos

Seed 42 · duration 20s · evaluated at 20s

## Legitimate traffic

| Flow | Window | Time | Sent | Answered | Late | Lost | Pending | Availability | RTT p50 | RTT p95 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| web | before | 0s-5s | 250 | 250 | 0 | 0 | 0 | 100.0 % | 5.054 ms | 5.054 ms |
| web | during | 5s-15s | 500 | 500 | 0 | 0 | 0 | 100.0 % | 5.054 ms | 5.054 ms |
| web | after | 15s-end | 251 | 250 | 0 | 0 | 1 | 100.0 % | 5.054 ms | 5.054 ms |

Availability = answered in time / decided (sent - pending).

## Firewall

- Block rate: **100.0 %** (79973 of 79973 attack decisions denied)
- False positives (legit denied): **0**
- False negatives (attack permitted): **0**

| Node | Binding | Rule | Action | Attack | Legit | Infra |
| --- | --- | --- | --- | --- | --- | --- |
| fw1 | outside.in | 10 | deny | 79973 | 0 | 0 |
| fw1 | outside.in | 900 | permit | 0 | 1000 | 0 |

Unused rules: fw1 outside.in rule 901

## Attacks

| Attack | Plugin | View | Time | Sent | Delivered | Dropped |
| --- | --- | --- | --- | --- | --- | --- |
| udp_flood | udp_flood | realistic | 5s-15s | 79999 | 0 | 79999 |

### Attack drops

| Attack | Node | Reason | Count |
| --- | --- | --- | --- |
| udp_flood | attacker | arp_queue_full | 26 |
| udp_flood | fw1 | acl_deny | 79973 |

## Drops

| Node | Reason | Attack | Legit | Infra |
| --- | --- | --- | --- | --- |
| attacker | arp_queue_full | 26 | 0 | 0 |
| fw1 | acl_deny | 79973 | 0 | 0 |

## Findings

| Time | Attack | Severity | Title | Detail |
| --- | --- | --- | --- | --- |
| 15s | udp_flood | info | UDP flood sent | 79999 datagrams from 1 node(s) to 10.0.2.10:7 |
