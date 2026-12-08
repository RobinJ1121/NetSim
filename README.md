# NetSim

> Packet-Tracer-artiger Netzwerk-Simulator: Netze per Drag'n'Drop aufbauen und die Kommunikation Schritt für Schritt nachvollziehen (in Arbeit) – dazu ein Angriffs-SDK zum Lernen von Netzwerksicherheit und Firewall-Design.

[![CI](https://github.com/RobinJ1121/NetSim/actions/workflows/ci.yml/badge.svg)](https://github.com/RobinJ1121/NetSim/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## ⚠️ Scope
NetSim ist eine **geschlossene Simulation**. Alle Geräte, Links und Pakete existieren nur im Modell; es gibt keine reale Netzwerk-I/O. Angriffe wirken ausschließlich auf das selbst definierte, simulierte Netz.

## Features
- **Simulation:** Hosts, Switches, Router, Firewalls; Ethernet, ARP, IPv4, ICMP, UDP (TCP geplant); deterministisch per Seed
- **Firewall:** ACLs pro Interface und Richtung, eigene Regel-Engines als Plugins
- **Angriffs-SDK:** eigene Angriffe als Python-Plugins mit klarem Contract
- **Builtin-Angreifer:** UDP-Flood (weitere geplant: SYN-Flood, DDoS, Firewall-Probing, Fuzzing)
- **Reports:** Verfügbarkeit des legitimen Traffics, Firewall-Trefferquote, False Positives/Negatives, Findings

## Quickstart
```bash
git clone https://github.com/RobinJ1121/NetSim.git
cd NetSim
uv sync
uv run netsim run scenarios/mvp_dos.yaml
```

Der Lauf schreibt `runs/<timestamp>/report.json` und `report.md` (mit `--trace` zusätzlich `trace.jsonl`). Mit `--watch` startet der Lauf bei jeder Änderung des Szenarios oder eines Plugins in `plugins/` neu. `uv run netsim attacks list` zeigt alle verfügbaren Angriffe, `uv run netsim validate <datei>` prüft ein Szenario. `uv run netsim trace <datei> <aktion>` zeigt den Weg einer Nutzeraktion (z. B. eines Pings aus `actions`) durchs Netz.

## Beispiel-Report
Der Report des MVP-Szenarios mit Regel 10: [`docs/examples/mvp_dos_report.md`](docs/examples/mvp_dos_report.md). Die Firewall verwirft den ganzen UDP-Flood, der legitime Traffic bleibt zu 100 % verfügbar. Ohne Regel 10 fällt die Verfügbarkeit während des Angriffs auf 0,4 %.

## Eigenen Angriff schreiben
Siehe [`docs/sdk.md`](docs/sdk.md).

## Architektur
Siehe [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Roadmap
- [x] Phase 0 – Setup, CI
- [x] Phase 1 – MVP: Engine, L2–L4 (UDP), Firewall, UDP-Flood, Report, CLI
- [ ] Phase 2b – Interaktiver Designer: Drag'n'Drop-Editor (PC, Server, Hub, Switch, Router, Firewall), Schritt-Modus mit Paketweg und Geräte-Tabellen
- [ ] Phase 2c – Netzwerk-Grundlagen ausbauen (Kandidaten: DHCP, DNS, Paket-Inspektor)
- [ ] Phase 2a – TCP, SYN-Flood, DDoS (100 Bots), HTML-Report, Angriffe im Editor, IDS-Platzhalter
- [ ] Phase 3 – Stateful Firewall, Firewall-Probing, Fuzzer, IPv4-Fragmente, PCAP-Export
- [ ] Phase 4 – IDS, NAT, VLAN, L2-Angriffe, IPv6

## Contributing
Issues und PRs willkommen. Workflow und Konventionen: [`docs/WORKFLOW.md`](docs/WORKFLOW.md).

## Lizenz
[MIT](LICENSE)
