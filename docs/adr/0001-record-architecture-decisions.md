# ADR 0001: Architekturentscheidungen als ADRs festhalten

- **Status:** angenommen
- **Datum:** 2026-12-01

## Kontext
Die Grundentscheidungen bis Architektur v0.2 stehen in `PROJECT_SUMMARY.md` (Tabelle „Entscheidungen“) und `docs/ARCHITECTURE.md`. Spätere Entscheidungen brauchen einen festen Ort mit Begründung, damit neue Sessions sie nachlesen können.

## Entscheidung
Jede neue Architekturentscheidung bekommt eine Datei `docs/adr/NNNN-titel.md` mit den Abschnitten Kontext, Entscheidung, Konsequenzen. Bestehende Entscheidungen 1–17 bleiben in `PROJECT_SUMMARY.md`; ändert sich eine davon, ersetzt sie ein ADR.

## Konsequenzen
- `ARCHITECTURE.md` beschreibt den aktuellen Stand, ADRs erklären, warum er so ist.
- Ein PR mit Strukturänderung enthält das passende ADR.
