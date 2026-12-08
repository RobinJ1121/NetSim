# Phase 2b (Interaktiver Designer) – Issue-Liste

Grundlage: ADR 0002, ADR 0003 und ADR 0004; UI-Entscheidungen in `docs/design/ui-phase2b.md`. Reihenfolge = Abhängigkeiten. Jedes Issue ≤ ~400 Zeilen Diff. Die Nummern hier sind lokal (E = Engine, U = UI); die GitHub-Nummer kommt beim Anlegen dazu.

**Abnahme der Phase:** Topologie mit PCs, Hub, Switch, Router und Server im Editor bauen, Ping senden, Schritt für Schritt inkl. ARP nachvollziehen und die ARP-/MAC-Tabellen je Schritt ansehen.

## Engine

| # | Titel | Inhalt | Akzeptanz |
|---|---|---|---|
| E1 ([#56](https://github.com/RobinJ1121/NetSim/issues/56)) | `feat(topology)`: Layout-Feld `pos` | Optionales `pos: {x, y}` (int) an jedem Knoten, im JSON-Schema; Engine ignoriert es | Szenario mit und ohne `pos` ⇒ gleicher Trace-Hash; Schema-Test |
| E2 ([#57](https://github.com/RobinJ1121/NetSim/issues/57)) | `feat(topology)`: Knotentypen `pc` und `server` | Beide als `Host` gebaut, gleiche Felder; `host` bleibt gültig; §5 und Beispiele | `pc`/`server` laden und pingen wie `host`; JSON-Schema enthält beide |
| E3 ([#58](https://github.com/RobinJ1121/NetSim/issues/58)) | `feat(devices)`: Hub | `type: hub`, `ports: N`; Repeater ohne MAC-Learning und ohne CPU-Queue, Frame an alle anderen Ports mit Link; kein Kollisionsmodell | Golden-Test: Ping über Hub, Frames erscheinen an allen Ports; Determinismus |
| E4 ([#59](https://github.com/RobinJ1121/NetSim/issues/59)) | `feat(stack)`: Tabellen-Events | `arp_update` (neu/aktualisiert/abgelaufen) und `mac_update` (gelernt/Port gewechselt/gealtert), Trace-Format Version 2 | Golden-Tests für Ping im selben Subnetz und über Router; festgeschriebener Hash begründet aktualisiert, Report unverändert |
| E5 ([#60](https://github.com/RobinJ1121/NetSim/issues/60)) | `feat(topology)`: Nutzeraktion Ping (Engine-Teil von [#40](https://github.com/RobinJ1121/NetSim/issues/40)) | Aktionen mit Sim-Zeitpunkt im Szenario (z. B. ICMP Echo von einem Host an eine IP); Pfad aus der `cause`-Kette; optional `netsim trace` | Ping `client` → `server` zeigt den Pfad inkl. ARP; Paket vom `attacker` endet an Regel 10 |
| E6 ([#61](https://github.com/RobinJ1121/NetSim/issues/61)) | `feat(replay)`: Zustand aus dem Trace | Aus Trace-Events zu einem Event-Index: Paketwege und ARP-/MAC-Tabellen pro Gerät; Routing-Tabelle aus dem gebauten Netz | Tabellen nach Schritt k stimmen mit dem Gerätezustand nach k Events überein (Property-Test) |
| E7 ([#73](https://github.com/RobinJ1121/NetSim/issues/73)) | `feat(topology)`: `duration` optional mit Deckel | Ohne `duration` bis zur leeren Queue, Deckel 60 s Sim-Zeit / 1 Mio. Events mit Hinweis (ADR 0004) | Ping ohne `duration` endet von selbst; Hub-Schleife endet am Deckel; festgeschriebene Hashes unverändert |
| E8 ([#74](https://github.com/RobinJ1121/NetSim/issues/74)) | `feat(topology)`: Warnungen statt Fehler | Gateway nicht angeschlossen, doppelte IP, Next Hop nicht angeschlossen, Interface ohne IP ⇒ Warnung mit Pfad; Geräte verhalten sich realistisch; CLI zeigt Warnungen (ADR 0004) | Je Warnung ein Szenario, das läuft und am erwarteten Drop scheitert; formal Kaputtes bleibt `ScenarioError`; Hashes unverändert |

## UI

Ergebnis der Design-Runde U0 ([#72](https://github.com/RobinJ1121/NetSim/issues/72)): `docs/design/ui-phase2b.md`. `package-lock.json` und generierter Code zählen nicht zur Zeilengrenze.

| # | Titel | Inhalt | Akzeptanz |
|---|---|---|---|
| U1 ([#75](https://github.com/RobinJ1121/NetSim/issues/75)) | `feat(api)`: API-Gerüst und `netsim ui` | FastAPI nur an `127.0.0.1`; YAML-Dateien im Ordner listen, öffnen, speichern, neu; Validierung (Fehler und Warnungen getrennt); YAML-Text für die Vorschau; JSON-Schema | Tests mit `TestClient`; Pfade außerhalb des Ordners abgelehnt; Roundtrip inkl. `pos`, `traffic`, `attacks` |
| U2 ([#76](https://github.com/RobinJ1121/NetSim/issues/76)) | `feat(api)`: Simulieren und Schrittliste | Lauf mit Fortschritt und Report; Schrittliste je Aktion (Hops, Sim-Zeit, Frame-Kurztext, Drop-Grund, Tabellenänderungen); Tabellen je Schritt, Routing, MACs | §5-Ping inkl. ARP und Antwort, `attacker` endet an Regel 10; Tabellen = `Replay.tables_at`; MVP-Flood ohne Trace-Übertragung |
| U3 ([#77](https://github.com/RobinJ1121/NetSim/issues/77)) | `feat(web)`: Frontend-Gerüst und Layout | Vite + Svelte + TS in `web/`, Build ins Paket, CI-Job; Leiste oben, Modus-Schalter, Fehlerzähler, YAML-Vorschau | `netsim ui` liefert die UI aus, Datei öffnen/speichern; CI-Job grün; Vitest |
| U4 ([#78](https://github.com/RobinJ1121/NetSim/issues/78)) | `feat(web)`: Arbeitsfläche und Geräte-Palette | Cytoscape, Drag'n'Drop, `pos`, Default-Namen und -Interfaces, IP leer, Löschen | Platzieren/Verschieben/Löschen landet in der YAML; Szenario ohne `pos` lesbar angeordnet |
| U5 ([#79](https://github.com/RobinJ1121/NetSim/issues/79)) | `feat(web)`: Kabel zwischen Ports | Kabel-Werkzeug mit Liste freier Ports, Löschen, Bandbreite/Latenz | Belegte Ports nicht wählbar; Link valide in der YAML |
| U6 ([#80](https://github.com/RobinJ1121/NetSim/issues/80)) | `feat(web)`: Eigenschaften-Panel | Name, IP/Maske, Gateway, Ports; MAC nur anzeigen; Fehler/Warnungen mit Hilfetext am Feld | Änderungen in YAML und Datei; Fehler vs. Warnung am Feld; Umbenennen passt Kabel an |
| U7 ([#81](https://github.com/RobinJ1121/NetSim/issues/81)) | `feat(web)`: Routen- und ACL-Editor | Statische Routen; ACL je Bindung: Regeln hinzufügen, löschen, verschieben; `default_action` | Reihenfolge bleibt; Regel 10 löschen und neu anlegen ergibt dieselbe Datei |
| U8 ([#82](https://github.com/RobinJ1121/NetSim/issues/82)) | `feat(web)`: Simulations-Modus mit animiertem Paketweg | Umschalten simuliert, Topologie gesperrt; Leiste unten (Aktion, Schritte pro Hop, Zeit-Slider), Hop-Text, Animation; Report bei großen Läufen | §5-Ping vor und zurück inkl. ARP; Drop an Regel 10 sichtbar; MVP-Flood mit Fortschritt und Report |
| U9 ([#83](https://github.com/RobinJ1121/NetSim/issues/83)) | `feat(web)`: Geräte-Tabellen | Klick auf Gerät: ARP, MAC, Routing zum Schritt; Änderungen markiert, abgelaufene ARP-Einträge grau | Tabellen füllen sich beim passenden Hop und leeren sich beim Zurückspringen |
| U10 ([#84](https://github.com/RobinJ1121/NetSim/issues/84)) | `feat(web)`: Ping aus der UI (UI-Teil von [#40](https://github.com/RobinJ1121/NetSim/issues/40)) | Ping-Knopf, `at` automatisch, neu simulieren, springen; Aktionsliste; 2-3 Beispiel-Szenarien | Abnahme der Phase (oben); Beispiel-Szenarien laden ohne Fehler |

**Größe:** E8 (#74), U2 (#76) und U3 (#77) liegen voraussichtlich über ~400 Zeilen; sie werden beim Umsetzen in 2 PRs geteilt („Part of #N“, der letzte „Closes #N“). Der PR zu U10 schließt #84 und #40.

**Reihenfolge:** E7 und E8 vor U1. U1 -> U2; U3 nach U1; U4 -> U5 -> U6 -> U7, U6 zusätzlich nach U2 (MACs); U8 nach U2 und U4; U9 nach U8; U10 zuletzt.

## Verschoben

- [#54](https://github.com/RobinJ1121/NetSim/issues/54) (Peak-Auslastung von Queues und Links) → Phase 2a.
- Angriffe im Editor platzieren, IDS-Platzhalter → Phase 2a.
- Paket-Inspektor pro Schicht, Ereignisliste, alle Frames mit Filter animieren, editierbare MACs, DHCP, DNS → Kandidaten für Phase 2c.
