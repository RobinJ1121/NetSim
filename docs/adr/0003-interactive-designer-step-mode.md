# ADR 0003: Interaktiver Netzwerk-Designer mit Schritt-Modus zuerst

- **Status:** angenommen
- **Datum:** 2026-12-08
- **Ergänzt:** ADR 0002 (Umfang von Phase 2b, Reihenfolge der Phasen danach)

## Kontext
Phase 1 (MVP) ist fertig. Sie liefert eine deterministische Engine, ein Angriffs-SDK, einen UDP-Flood und einen Report. Die eigentliche Produktidee ist aber ein **vollständig interaktiver Netzwerk-Designer**: Geräte (PC, Server, Hub, Switch, Router, …) per Drag'n'Drop platzieren, verkabeln und die Kommunikation zwischen ihnen Schritt für Schritt nachvollziehen. Angriffe, SDK und Report sind die zweite Säule, nicht der Einstieg.

ADR 0002 hat Editor und Replay schon für Phase 2b vorgesehen. Offen waren das Interaktionsmodell, was man beim Nachvollziehen sieht, die Geräteliste und wo das Layout gespeichert wird. Die Engine kennt bisher nur Batch-Läufe (`run_scenario()` bis `duration`), keinen Hub, keine Unterscheidung PC/Server und keine Ereignisse für Tabellen wie ARP-Cache oder MAC-Tabelle.

## Entscheidung
1. **Fokus:** Erst der Designer, Security danach. Neue Reihenfolge: 0 → 1 → **2b → 2c → 2a** → 3 → 4. Phase 2c baut die Netzwerk-Grundlagen aus (Kandidaten: DHCP, DNS, Paket-Inspektor, Ereignisliste; Umfang nach 2b). Angriffe im Editor, der IDS-Platzhalter und #54 (Peak-Auslastung) wandern nach 2a.
2. **Schritt-Modus durch Aufzeichnen, nicht live:** Die Engine simuliert einen Lauf vollständig und deterministisch. Die UI navigiert im aufgezeichneten Trace vor und zurück (Packet-Tracer-artiger Simulationsmodus). Jede Änderung an Topologie oder Konfiguration startet eine neue Simulation von vorn. Es gibt keine Eingriffe in einen laufenden Simulator.
3. **Nutzeraktionen sind Szenario-Eingaben:** Aktionen wie „Ping von `pc1` an `10.0.2.10`“ werden mit Sim-Zeitpunkt ins Szenario geschrieben und danach neu simuliert. Damit bleibt „gleicher Seed + gleiche Datei ⇒ gleicher Trace-Hash“ gültig. Das Format legt das Engine-Issue zu #40 fest.
4. **Nachvollziehen heißt in 2b:** animierter Paketweg (aus `frame_tx`/`frame_rx`/`drop` und der `cause`-Kette) und **Geräte-Tabellen** zu jedem Zeitpunkt.
   - Dynamische Tabellen (ARP-Cache, MAC-Tabelle) melden die Geräte als neue `TraceEvent`s (`arp_update`, `mac_update`). Der Zustand zu einem Zeitpunkt wird daraus rekonstruiert, ohne Snapshots.
   - Statische Konfiguration (Routing-Tabelle inkl. direkt verbundener Netze) liefert das Backend aus dem gebauten Netz.
   - Das Trace-Format bekommt dafür Version 2. Der festgeschriebene Trace-Hash ändert sich damit bewusst und wird im selben PR begründet aktualisiert.
   - Paket-Inspektor pro Schicht und Ereignisliste sind nicht Teil von 2b (Kandidaten für 2c); die Frame-Bytes stehen dafür schon im Trace.
5. **Layout in der Szenario-YAML:** Jeder Knoten bekommt ein optionales Feld `pos: {x, y}` (ganze Zahlen). Die Engine ignoriert es; es fließt nicht in den Trace ein. Die YAML bleibt die einzige Wahrheit (ADR 0002).
6. **Geräte für die Palette in 2b:** `pc`, `server`, `hub`, `switch`, `router`, `firewall`.
   - `pc` und `server` sind eigene Knotentypen, die beide als `Host` gebaut werden. `host` bleibt als allgemeiner Typ gültig.
   - `hub` ist ein Repeater ohne MAC-Learning und ohne CPU-Queue: Jeder Frame geht an alle anderen Ports mit Link. Kollisionen (CSMA/CD, Half-Duplex) werden in 2b **nicht** modelliert.
7. **Unverändert aus ADR 0002:** YAML als einzige Wahrheit, JSON-Schema für die UI, API nur an `127.0.0.1`, Simulation socketfrei. Stack FastAPI + Svelte + Cytoscape.js, sofern die gemeinsame Design-Runde nichts anderes ergibt. Die UI wird gemeinsam entworfen.

## Konsequenzen
- Die Engine-Arbeit für 2b (Layout-Feld, Gerätetypen, Hub, Tabellen-Events, Nutzeraktionen) kann vor dem UI-Entwurf starten (`docs/roadmap/phase2b-issues.md`).
- Neu simulieren bei jeder Änderung ist für Lern-Topologien billig (lokal ca. 80 000 Events/s). Große Läufe wie der MVP-Flood (ca. 500 000 Events) braucht der Schritt-Modus nicht; wie die UI damit umgeht, klärt die Design-Runde.
- Ein Modul `replay` rekonstruiert Paketwege und Tabellenzustände aus dem Trace in Python. So bleibt die Logik testbar und deterministisch, die UI zeigt nur an. Die genaue Aufteilung zwischen Backend und Browser bestätigt die Design-Runde.
- Ein Hub ohne Kollisionsmodell zeigt nur das Fluten, nicht den Unterschied in der Kollisionsdomäne. Ob und wann Kollisionen kommen, ist offen.
- Phase 2a (TCP, DDoS) verschiebt sich nach hinten. Der Benchmark in `tests/perf` bleibt Pflicht.

## Offene Fragen (Design-Runde)

Beantwortet in der Design-Runde U0 (#72): `docs/design/ui-phase2b.md`; Änderungen an Engine-Regeln in ADR 0004.

- Schrittweite im Schritt-Modus: pro Event, pro Hop eines Pakets oder pro Zeitintervall.
- Wie lange ein Lauf im Designer dauert, wenn das Szenario keine `duration` braucht (z. B. bis keine Events mehr anstehen).
- Konfiguration nur über Formulare oder zusätzlich direkt in der YAML.
- Zielgruppe (eigenes Lernen, Demo, andere Studierende) und maximale Topologiegröße.
