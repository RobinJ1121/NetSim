# ADR 0002: Web-UI mit Topologie-Editor vor TCP (Phase 2b vor 2a)

- **Status:** angenommen
- **Datum:** 2026-12-01
- **Ersetzt:** Entscheidung 3 („GUI“) in `PROJECT_SUMMARY.md` teilweise (Umfang und Zeitpunkt der Web-UI)

## Kontext
Architektur v0.2 plante nach dem MVP zuerst Phase 2a (TCP, SYN-Flood, DDoS, HTML-Report) und danach Phase 2b (Web-UI mit Ansicht, Replay und ACL-Editor). Gewünscht ist zusätzlich ein **Drag'n'Drop-Topologie-Editor** wie in Packet Tracer. Er war nicht eingeplant. Beide Phasen hängen nicht voneinander ab: Die UI braucht kein TCP, und TCP braucht keine UI.

## Entscheidung
1. **Reihenfolge:** Phase 2b kommt direkt nach dem MVP, Phase 2a danach. Die Bezeichnungen 2a/2b bleiben, damit bestehende Verweise gültig sind.
2. **Umfang 2b:** Topologie-Editor mit Geräte-Palette, Drag'n'Drop, Kabeln zwischen Ports und Eigenschaften-Panel (IP, Gateway, ACL). Dazu kommen „Simulation starten“, Replay mit animierten Paketen und der IDS-Platzhalter. Stack: FastAPI + Svelte + Cytoscape.js.
3. **Eine Wahrheit:** Die Szenario-YAML bleibt die einzige Quelle. Der Editor lädt und speichert genau diese Datei, ohne eigenes Datenformat.
4. **Schema-Export in Phase 1:** Issue 13 exportiert zusätzlich ein JSON-Schema des Szenarios (`netsim schema`, aus dem pydantic-Modell erzeugt). Die UI prüft Eingaben damit, ohne Validierungslogik zu duplizieren. Maßgeblich bleibt die Validierung im Backend.
5. **Sandbox:** Die API ist die einzige Stelle mit Netzwerk-I/O. Sie bindet nur an `127.0.0.1` und liefert UI und Simulationsergebnisse aus; die Simulation selbst bleibt socketfrei. Den Server startet die CLI (`netsim ui`) über uvicorn; eigener Code importiert weiterhin kein `socket`. API-Tests laufen in-process (`TestClient`), `pytest-socket` bleibt aktiv.

## Konsequenzen
- Das Projekt ist früher sichtbar und vorführbar (Portfolio). Szenarien für 2a (100 Bots) lassen sich im Editor bauen und im Replay prüfen.
- Die Engine wird erst in 2a unter DDoS-Last gemessen. Der Benchmark ab Phase 1 (`tests/perf`) bleibt deshalb Pflicht, damit Performance-Probleme nicht erst nach der UI auffallen.
- Die Replay-Schnittstelle (Trace-Events → UI) muss vor TCP stehen. Neue Event-Typen aus 2a müssen sich in sie einfügen; das Event-Format wird deshalb in 2b versioniert.
- Phase 2b wird größer als geplant und braucht eine eigene Issue-Liste (`docs/roadmap/phase2b-issues.md`), bevor sie startet.
