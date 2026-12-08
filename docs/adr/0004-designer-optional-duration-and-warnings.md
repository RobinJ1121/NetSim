# ADR 0004: Optionale `duration` und Warnungen statt Fehler für den Designer

- **Status:** angenommen
- **Datum:** 2026-12-08
- **Ergänzt:** ADR 0002 (Validierung im Backend), ADR 0003 (offene Fragen der Design-Runde)

## Kontext
Die UI-Design-Runde (U0, `docs/design/ui-phase2b.md`) hat die offenen Fragen aus ADR 0003 beantwortet. Zwei Antworten ändern Regeln der Engine:
- `duration` ist im Szenario Pflicht. Für einen Ping im Designer ist die Dauer egal; Studierende sollen sie nicht wählen müssen.
- Die Validierung lehnt heute inhaltlich falsche, aber formal gültige Konfiguration ab (Gateway nicht im angeschlossenen Netz, doppelte IP, Next Hop nicht angeschlossen). Dann läuft keine Simulation. Der Designer soll aber gerade solche Fehler im Netz sichtbar machen: Der Ping scheitert, und man sieht, wo.

## Entscheidung
1. **`duration` optional:** Ohne `duration` läuft die Simulation, bis keine Events mehr anstehen. Ein fester Deckel von **60 s Sim-Zeit oder 1 Mio. Events** (was zuerst eintritt) beendet Läufe mit Schleifen oder Dauerverkehr; das Ergebnis trägt dann einen Hinweis. Der Deckel steht im Code, nicht im Szenario. Mit `duration` bleibt alles wie bisher.
2. **Zwei Klassen von Problemen:**
   - **Fehler** (formal kaputt: keine gültige IP, unbekannter Port, doppelt belegter Link-Endpunkt, unbekannte Felder) verhindern die Simulation wie bisher (`ScenarioError`).
   - **Warnungen** (inhaltlich falsch: Gateway nicht in einem angeschlossenen Netz, doppelte IP, Next Hop einer Route nicht angeschlossen, Interface ohne IP) werden mit Pfad gemeldet; die Simulation läuft. Die Geräte verhalten sich dann realistisch (z. B. Drop `no_route`).
   - Die Regel gilt für Designer und CLI gleich. `netsim validate` und `netsim run` zeigen Warnungen an.
3. **IP optional:** Ein Interface darf ohne IP konfiguriert sein (frisch platziertes Gerät). Das ist eine Warnung; wie sich das Interface dann verhält, legt E8 fest.

## Konsequenzen
- Neue Engine-Issues vor den betroffenen UI-Issues: E7 (#73, optionale `duration` mit Deckel) und E8 (#74, Warnungen, optionale IP, Geräteverhalten).
- Bestehende Szenarien mit `duration` und ohne Fehlkonfiguration ergeben denselben Trace-Hash; die festgeschriebenen Hashes bleiben.
- Das JSON-Schema beschreibt weiter nur Struktur; Fehler und Warnungen kommen aus dem Backend, getrennt, damit die UI sie am Feld unterscheiden kann.
- Für jede Warnung braucht es ein definiertes Geräteverhalten und einen Test, der zeigt, dass der Lauf am erwarteten Drop scheitert.
