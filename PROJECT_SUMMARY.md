# Projektzusammenfassung – NetSim (Stand: 2026-12-08)

## Ziel
Ein Netzwerk-Simulator im Stil von Packet Tracer als **Portfolio-Projekt** (Cyber-Security-Studium, ≥10 h/Woche). Alle Geräte, Links und Pakete sind simuliert; es gibt keine reale Netzwerk-I/O.

**Erste Säule – interaktiver Netzwerk-Designer (ADR 0003):** Geräte (PC, Server, Hub, Switch, Router, Firewall) per Drag'n'Drop platzieren und verkabeln, dann die Kommunikation Schritt für Schritt nachvollziehen: animierter Paketweg und Geräte-Tabellen (ARP-Cache, MAC-Tabelle, Routing) zu jedem Zeitpunkt.

**Zweite Säule – Netzwerksicherheit:** Ein **Angriffs-SDK** erlaubt eigene Angriffe als Plugins. **Vorkonfigurierte Angreifer** (DoS/DDoS, Firewall-Evasion, Fuzzing) testen ausschließlich das eigene simulierte Netz. Pro Lauf entsteht ein **Report**: erkannt, geblockt oder durchgelassen, Firewall-Trefferquote, Schwachstellen.

**Leitplanke:** Keine Funktion darf reale fremde Systeme ansprechen. Ausgeschlossen sind Raw Sockets, Scapy-`send()`, Bridges zu echten Interfaces und das Replay von PCAPs auf reale Netze. Erlaubt sind der PCAP-**Export** zur Analyse in Wireshark und das Einlesen von PCAPs als Traffic-Quelle innerhalb der Simulation.

## Entscheidungen

| # | Thema | Entscheidung |
|---|---|---|
| 1 | Kenntnisstand | OOP bekannt; fortgeschrittene Python-Features dürfen genutzt werden und sollen kurz erklärt werden |
| 2 | Stack | Python 3.12+ (Engine + SDK), uv, ruff, mypy --strict, pytest, hypothesis, pydantic v2, Typer + Rich |
| 3 | GUI | CLI-first; Web-UI mit Drag'n'Drop-Topologie-Editor ab Phase 2b, direkt nach dem MVP (FastAPI + Svelte + Cytoscape.js, Szenario-YAML als einzige Wahrheit inkl. Layout `pos`); siehe ADR 0002. Schritt-Modus durch Aufzeichnen: vollständiger Lauf, Vor/Zurück im Trace, Neu-Simulation bei Änderungen, Nutzeraktionen als Szenario-Eingaben; siehe ADR 0003 |
| 4 | Umfang | Portfolio-Projekt, ≥10 h/Woche, kein festes Enddatum |
| 5 | Layer | L2 Ethernet/ARP/MAC-Learning · L3 IPv4/statisches Routing/ICMP · L4 UDP, TCP mit SYN-Backlog ab Phase 2a · L7 abstrakte Services |
| 6 | Pakete | Hybrid: strukturierte Header ↔ echte Bytes; Geräte parsen selbst (Fuzzing trifft echte Parser) |
| 7 | Zeitmodell | Discrete-Event-Simulation, Sim-Zeit als `int` ns, Seed ⇒ deterministisch |
| 8 | Skalierung | Einfacher DoS (Single Source, per IP-Regel blockbar); DDoS mit 100 Bots |
| 9 | Firewall | Zustandslose ACLs (First-Match, Implicit Deny), danach stateful. **Nutzer schreibt eigene Regeln (YAML) und eigene `RuleEngine`-Plugins.** |
| 10 | IDS | Gewünscht. Zunächst **nur visuell** (Knotentyp im UI ab Phase 2a, `NullSensor`; ADR 0003), technische Umsetzung in Phase 4 |
| 11 | Angreifer-Sicht | Realistisch: Angreifer sieht nur seinen Knoten, Recon gehört zum Angriff. Explizit aktivierbarer God-Mode für Tests |
| 12 | Plugin-Form | Python-Klasse, Lifecycle `setup → on_packet → teardown`, Timer über Kontext, Discovery über Entry-Points und `plugins/`, Reload per `--watch` |
| 13 | Import Packet Tracer/GNS3 | Nein |
| 14 | PCAP | Später (Phase 3). Ist durch echte Frame-Bytes ein reiner Trace-Subscriber, keine Vorab-Architektur nötig |
| 15 | Repo | `RobinJ1121/NetSim` (vorher `Packet_Tracer`), **öffentlich** (Branch-Protection im Free-Plan). `.gitignore`-Template **Python**, Lizenz **MIT** (RobinJ1121), Hash **SHA-1** |
| 16 | Name | Projekt- und Paketname **NetSim** / `netsim`; Repo `RobinJ1121/NetSim` |
| 17 | Architektur | v0.2 freigegeben (2026-12-01): ACL-Fast-Path vor CPU-Queue, Determinismus-Regeln, Label-Propagation, Performance-Budget, MTU/Fragmente/Checksummen, SDK-Typing, Sandbox-Enforcement (ruff TID251, pytest-socket), Phase 2 geteilt in 2a/2b |

### Begründungen der Repo-Entscheidungen
- **Python-`.gitignore`:** Deckt die Python-Standardfälle ab; projektspezifische Ergänzungen stehen in der mitgelieferten `.gitignore`. `uv.lock` wird committet, damit Abhängigkeiten reproduzierbar sind.
- **MIT:** Einfach, verbreitet, ohne Hürden für Recruiter oder Forks, mit Gewährleistungsausschluss.
- **SHA-1 statt SHA-256:**
  - SHA-1- und SHA-256-Repos können nicht gegenseitig pushen oder fetchen, und es gibt keine Konvertierung an Ort und Stelle.
  - Das Tooling (CI-Actions, Hooks, Cloud-Sessions) unterstützt SHA-256 noch nicht verlässlich.
  - Git nutzt seit 2.13 ein gehärtetes SHA-1 (resistent gegen SHAttered).

## Architektur (Kurzfassung, Details in `docs/ARCHITECTURE.md`)
- **Prinzipien:** geschlossene Sandbox · deterministisch · Geräte sehen nur Bytes · Ground-Truth-Labels (`attack`/`legit`) nur für die Auswertung · Simulationslogik emittiert `TraceEvent`s, Beobachter (Metrics, Log, UI, PCAP) sind Subscriber.
- **DoS-Mechanik:** CPU-Queue pro Knoten (`cpu_pps`), Egress-Queue pro Link, legitimer Traffic-Generator misst die Verfügbarkeit vor, während und nach dem Angriff.
- **Pakete:** `core`, `packets`, `net`, `devices`, `stack`, `services`, `firewall`, `traffic`, `topology`, `sdk`, `attacks`, `analysis`, `cli` (+ `replay`, `api`, `web` in Phase 2b).
- **SDK-Kontext:** `every/after` (Timer) · `send_ip/send_udp` (über den Stack des Knotens, Spoofing möglich) · `send_raw` (rohe Bytes für Fuzzing) · `finding` · `log` · `view` (Realistic/God).
- **Import-Guard:** Plugins mit `socket`, `scapy`, `subprocess`, `requests` usw. werden nicht geladen. Das schützt vor Versehen, ist aber keine Security-Grenze.

## Phasenplan
Reihenfolge: 0 → 1 → 2b → 2c → 2a → 3 → 4 (ADR 0002, ADR 0003).

| Phase | Inhalt | Abnahme |
|---|---|---|
| 0 | Repo-Tooling, CI, CLAUDE.md, Skelett | CI grün |
| 1 – MVP | Engine, Eth/ARP/IPv4/ICMP/UDP, Host/Switch/Router/Firewall, ACL, Loader, Traffic, SDK v0, `udp_flood`, Report, CLI | Flood senkt die Verfügbarkeit, eine `deny`-Regel stellt sie wieder her; Trace deterministisch (**erledigt**) |
| 2b | Interaktiver Designer: Editor (PC/Server/Hub/Switch/Router/Firewall), Schritt-Modus, animierter Paketweg, Geräte-Tabellen, Ping als Nutzeraktion | Topologie im Editor bauen, Ping senden, Schritt für Schritt inkl. ARP nachvollziehen, ARP-/MAC-Tabellen je Schritt ansehen |
| 2c | Netzwerk-Grundlagen ausbauen; Kandidaten: DHCP, DNS, Paket-Inspektor, Ereignisliste | Umfang nach 2b |
| 2a | TCP + SYN-Flood, DDoS (100 Bots), HTML-Report, Angriffe im Editor, IDS-Platzhalter, Peak-Auslastung (#54) | DDoS < 30 s Laufzeit |
| 3 | Stateful FW, `fw_probe` + ACL-Analyse, Fuzzer, IPv4-Fragmente, PCAP-Export | Fuzzer findet eingebauten Parser-Bug |
| 4 | IDS, NAT, VLAN, ARP-Spoofing, MAC-Flooding, IPv6 | Report mit „erkannt“-Spalte |

## Status & nächste Schritte
- [x] Anforderungen geklärt
- [x] Architektur v0.2 (`docs/ARCHITECTURE.md`)
- [x] GitHub-Repo anlegen (öffentlich, README, Python-.gitignore, MIT, SHA-1)
- [x] Claude GitHub App nur für dieses Repo installieren (siehe `docs/WORKFLOW.md`)
- [ ] Cloud-Environment auf Netzwerkzugriff **Limited** stellen (für uv/pip)
- [ ] Branch-Protection auf `main` (PR Pflicht; grüne CI ab Phase 0)
- [x] Architektur v0.2 freigegeben; Projektname NetSim
- [x] Phase 0: `pyproject.toml`, CI, Skelett, pre-commit, Issue-Liste für Phase 1 (`docs/roadmap/phase1-issues.md`)
- [ ] Branch-Protection um den CI-Check ergänzen (nach dem ersten CI-Lauf auf `main`)
- [x] UI-Zeitpunkt entschieden: Phase 2b (Web-UI + Editor) vor 2a (ADR 0002)
- [x] Phase 1 (MVP) abgeschlossen (#4–#22)
- [x] Fokus neu: interaktiver Designer mit Schritt-Modus zuerst, Security danach (ADR 0003)
- [ ] Gemeinsame UI-Design-Runde für Phase 2b; Engine-Issues aus `docs/roadmap/phase2b-issues.md` können vorher starten
- [ ] Phase-1-Issues auf GitHub anlegen

## Dateien in diesem Paket
| Datei | Zweck |
|---|---|
| `PROJECT_SUMMARY.md` | Diese Zusammenfassung (Kontext für neue Chats/Sessions) |
| `CLAUDE.md` | Arbeitsanweisungen für Claude im Repo (wird automatisch geladen) |
| `README.md` | README-Gerüst |
| `.gitignore` | Vollständige Version (ersetzt das GitHub-Template) |
| `LICENSE` | MIT (RobinJ1121) |
| `docs/ARCHITECTURE.md` | Architektur v0.2 |
| `docs/WORKFLOW.md` | GitHub-Anbindung, Arbeitsweise mit Claude, Branch-/Commit-Strategie |
