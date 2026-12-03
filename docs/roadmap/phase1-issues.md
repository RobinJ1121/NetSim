# Phase 1 (MVP) – Issue-Liste

Reihenfolge = Abhängigkeiten. Jedes Issue ≤ ~400 Zeilen Diff, mit Prüfbefehl. Abnahme der Phase: Szenario aus ARCHITECTURE §5 läuft end-to-end, Regel 10 stellt die Verfügbarkeit her, Trace-Hash deterministisch.

**Stand:** Alle 19 Issues umgesetzt; die Abnahme prüft `tests/integration/test_mvp_acceptance.py` (ARCHITECTURE §5).

| # | Titel | Inhalt | Akzeptanz |
|---|---|---|---|
| 1 | `feat(core)`: Simulator & Event-Queue | `heapq`-Queue mit Sequenz-Tie-Break, `int`-ns-Uhr, abgeleitete Seeds (SHA-256), Timer `every/after` mit absoluten Zeitpunkten | `pytest tests/unit/core` grün, Timer-Drift-Test bei 3000 pps |
| 2 | `feat(core)`: EventBus, TraceEvent, TraceHasher | Subscriber-API, kanonisches JSON, In-Memory-Hash, optionaler JSONL-Writer | Gleiche Events ⇒ gleicher Hash |
| 3 | `feat(packets)`: Ethernet & ARP | `pack/unpack`, `ParseError(layer, offset, reason)` | Roundtrip- und „Bytes → nur ParseError“-Property-Tests |
| 4 | `feat(packets)`: IPv4 & ICMP | inkl. Checksummen, Fragment-Erkennung | wie #3 |
| 5 | `feat(packets)`: UDP & `fix_checksums` | Pseudo-Header-Checksumme, `ParsedPacket` | wie #3 |
| 6 | `feat(net)`: Interface & Link | Egress-Queue (Drop-Tail), Sendeverzögerung, Latenz, MTU, `Envelope` | Queue-Overflow erzeugt `drop(queue_full)` |
| 7 | `feat(devices)`: Node-Basis & Switch | CPU-Queue, MAC-Learning, Flooding | Golden-Test MAC-Learning |
| 8 | `feat(stack)`: Host-Stack | ARP-Cache + Pending-Queue, IPv4-Delivery, ICMP Echo, UDP-Sockets, Label-Propagation | Golden-Test Ping im selben Subnetz |
| 9 | `feat(devices)`: Router | LPM-Routing, TTL, Time Exceeded / Unreachable | Golden-Test Ping über Router |
| 10 | `feat(firewall)`: Rule-Modell & StatelessAcl | First-Match, Ranges, Default deny, Hit-Counter, `RuleEngine`-Protokoll | Tabellengetriebene ACL-Tests |
| 11 | `feat(devices)`: Firewall-Gerät | ACL-Fast-Path vor CPU-Queue, `in/out` pro Interface | Deny-Regel entlastet CPU-Queue |
| 12 | `feat(services)`: Service-Basis & `udp_echo` | Port → Handler | Echo-Roundtrip-Test |
| 13 | `feat(topology)`: Szenario-Schema & Loader | pydantic-Schema, Einheiten (`20s`, `100Mbps`), Validierung, JSON-Schema-Export (`netsim schema`) für die UI in Phase 2b | `netsim validate` auf §5-Szenario; exportiertes Schema validiert das §5-Szenario |
| 14 | `feat(traffic)`: Legit-Traffic-Generator | Rate, Antwortmessung, Verfügbarkeit | Verfügbarkeit ≈100 % ohne Angriff |
| 15 | `feat(sdk)`: Attack-Basis, Context, Loader, Import-Guard | `params_model` aus Generic, `RealisticView`, AST-Guard | Guard lehnt `import socket` ab |
| 16 | `feat(attacks)`: `udp_flood` | Builtin-Plugin | Flood senkt Verfügbarkeit im §5-Szenario |
| 17 | `feat(analysis)`: Metriken & Report | JSON + Markdown, FP/FN, Hits pro Regel | Report zeigt Hits von Regel 10 |
| 18 | `feat(cli)`: `run`, `validate`, `attacks list` | Typer + Rich | `netsim run scenarios/mvp_dos.yaml` erzeugt `runs/<ts>/report.md` |
| 19 | `test`: MVP-Abnahme & Determinismus | Integrationstest §5 mit/ohne Regel 10, Trace-Hash 2×, Benchmark (`slow`) | CI grün auf 3.12 und 3.13 |
