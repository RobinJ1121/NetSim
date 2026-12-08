# Phase 2b (Interaktiver Designer) – Issue-Liste

Grundlage: ADR 0002 und ADR 0003. Reihenfolge = Abhängigkeiten. Jedes Issue ≤ ~400 Zeilen Diff. Die Nummern hier sind lokal (E = Engine, U = UI); die GitHub-Nummer kommt beim Anlegen dazu.

**Abnahme der Phase:** Topologie mit PCs, Hub, Switch, Router und Server im Editor bauen, Ping senden, Schritt für Schritt inkl. ARP nachvollziehen und die ARP-/MAC-Tabellen je Schritt ansehen.

## Engine (kann vor der UI-Design-Runde starten)

| # | Titel | Inhalt | Akzeptanz |
|---|---|---|---|
| E1 ([#56](https://github.com/RobinJ1121/NetSim/issues/56)) | `feat(topology)`: Layout-Feld `pos` | Optionales `pos: {x, y}` (int) an jedem Knoten, im JSON-Schema; Engine ignoriert es | Szenario mit und ohne `pos` ⇒ gleicher Trace-Hash; Schema-Test |
| E2 ([#57](https://github.com/RobinJ1121/NetSim/issues/57)) | `feat(topology)`: Knotentypen `pc` und `server` | Beide als `Host` gebaut, gleiche Felder; `host` bleibt gültig; §5 und Beispiele | `pc`/`server` laden und pingen wie `host`; JSON-Schema enthält beide |
| E3 ([#58](https://github.com/RobinJ1121/NetSim/issues/58)) | `feat(devices)`: Hub | `type: hub`, `ports: N`; Repeater ohne MAC-Learning und ohne CPU-Queue, Frame an alle anderen Ports mit Link; kein Kollisionsmodell | Golden-Test: Ping über Hub, Frames erscheinen an allen Ports; Determinismus |
| E4 ([#59](https://github.com/RobinJ1121/NetSim/issues/59)) | `feat(stack)`: Tabellen-Events | `arp_update` (neu/aktualisiert/abgelaufen) und `mac_update` (gelernt/Port gewechselt/gealtert), Trace-Format Version 2 | Golden-Tests für Ping im selben Subnetz und über Router; festgeschriebener Hash begründet aktualisiert, Report unverändert |
| E5 ([#60](https://github.com/RobinJ1121/NetSim/issues/60)) | `feat(topology)`: Nutzeraktion Ping (Engine-Teil von [#40](https://github.com/RobinJ1121/NetSim/issues/40)) | Aktionen mit Sim-Zeitpunkt im Szenario (z. B. ICMP Echo von einem Host an eine IP); Pfad aus der `cause`-Kette; optional `netsim trace` | Ping `client` → `server` zeigt den Pfad inkl. ARP; Paket vom `attacker` endet an Regel 10 |
| E6 ([#61](https://github.com/RobinJ1121/NetSim/issues/61)) | `feat(replay)`: Zustand aus dem Trace | Aus Trace-Events zu einem Event-Index: Paketwege und ARP-/MAC-Tabellen pro Gerät; Routing-Tabelle aus dem gebauten Netz | Tabellen nach Schritt k stimmen mit dem Gerätezustand nach k Events überein (Property-Test) |

## UI (Inhalt erst nach der gemeinsamen Design-Runde)

Platzhalter. Zuschnitt, Abläufe und Aussehen entstehen gemeinsam (CLAUDE.md, Phase 2b). Offene Fragen stehen in ADR 0003.

| # | Titel | Inhalt |
|---|---|---|
| U0 | `docs`: UI-Design-Runde | Ergebnis der gemeinsamen Runde als Dokument; schneidet U1 ff. endgültig |
| U1 | `feat(api)`: API-Grundgerüst und `netsim ui` | FastAPI nur an `127.0.0.1`; Szenario laden, validieren, speichern, simulieren; Tests in-process |
| U2 | `feat(web)`: Arbeitsfläche und Geräte-Palette | Drag'n'Drop, `pos` speichern |
| U3 | `feat(web)`: Kabel zwischen Ports | Links anlegen und löschen |
| U4 | `feat(web)`: Eigenschaften-Panel | IP, Gateway, Routen, ACL |
| U5 | `feat(web)`: Schritt-Modus mit animiertem Paketweg | Vor/Zurück, Neu-Simulation bei Änderungen |
| U6 | `feat(web)`: Geräte-Tabellen | ARP-Cache, MAC-Tabelle, Routing-Tabelle je Schritt |
| U7 | `feat(web)`: Ping aus der UI (UI-Teil von #40) | Aktion anlegen, neu simulieren, zum Zeitpunkt springen |

## Verschoben

- [#54](https://github.com/RobinJ1121/NetSim/issues/54) (Peak-Auslastung von Queues und Links) → Phase 2a.
- Angriffe im Editor platzieren, IDS-Platzhalter → Phase 2a.
- Paket-Inspektor pro Schicht, Ereignisliste, DHCP, DNS → Kandidaten für Phase 2c.
