# CLAUDE.md – NetSim

Netzwerk-Simulator (Packet-Tracer-artig) mit Angriffs-SDK. Lern- und Portfolio-Projekt. Alles läuft in einer geschlossenen Simulation.

## Harte Regeln (Sandbox)
- **Keine reale Netzwerk-I/O:** kein `socket`, kein Scapy-`send`, kein `subprocess` zum Senden, keine Bridges zu echten Interfaces.
- Durchgesetzt per ruff `TID251` (banned-api) und `pytest-socket`; diese Regeln nicht abschwächen.
- PCAP nur **exportieren** (Analyse) bzw. als Traffic-Quelle **innerhalb** der Simulation lesen.
- Weise den Nutzer darauf hin, wenn eine Anfrage diese Grenze überschreiten würde.

## Kontext
- Architektur: `docs/ARCHITECTURE.md` (vor größeren Änderungen lesen). Entscheidungen: `PROJECT_SUMMARY.md`, neue als ADR in `docs/adr/`.
- Nutzer: Cyber-Security-Student, kennt OOP. Fortgeschrittene Python-Features sind erlaubt, dann mit kurzer Erklärung. **Antworten auf Deutsch**, Code/Kommentare/Commits auf Englisch.

## Befehle
```bash
uv sync                      # Abhängigkeiten
uv run pytest                # Tests
uv run pytest -m "not slow"  # schnelle Tests
uv run ruff check . --fix && uv run ruff format .
uv run mypy src
uv run netsim run scenarios/<name>.yaml
```

## Code-Konventionen
- Python 3.12+, `src/`-Layout, vollständige Type Hints (mypy --strict), pydantic v2 für Config/Params.
- **Determinismus:** kein `random` auf Modulebene, kein `time.time()`. Nur `Simulator.rng` bzw. `ctx.rng` und Sim-Zeit (`int` ns intern, Sekunden in der SDK-API).
- **Geräte sehen nur Bytes:** Parsing über `packets.*.unpack()`. Ungültige Eingaben ⇒ **nur** `ParseError`. Ground-Truth-Labels nie in Gerätelogik verwenden.
- **Beobachtung über `TraceEvent`s** auf dem `EventBus`; keine Prints/Logs in der Simulationslogik.
- Kommentare nur bei nicht offensichtlicher Logik; Docstrings für öffentliche API (SDK!).

## Workflow
- 1 Issue = 1 Branch (`feat/<nr>-<slug>`, `fix/…`, `docs/…`) = 1 PR, Ziel ≤ ~400 geänderte Zeilen.
- Nie direkt auf `main` pushen. Conventional Commits (`feat(packets): …`).
- Größere Aufgaben: erst Plan vorlegen, dann umsetzen.

## Arbeitsweise mit Claude (eingespielt)
- **Pro Issue:** Plan vorlegen (Dateien, Festlegungen, Tests, Umfang) → nach Freigabe auf `feat/<GitHub-Nr>-<slug>` von aktuellem `main` umsetzen → PR öffnen.
- **Issue-Nummern:** GitHub zählt Issues und PRs gemeinsam; Roadmap-Nr. in `docs/roadmap/phase1-issues.md` + 3 = GitHub-Nr.
- **PR:** Titel/Beschreibung auf Englisch, mit `Closes #N`, Abschnitten Summary/Tests/Size und Abweichungen vom Plan. Über ~400 Zeilen: in mehrere PRs teilen („Part of #N“, der letzte „Closes #N“).
- **Nach dem PR:** fragen, ob Auto-fix eingeschaltet werden soll. Gemergt wird **nur vom Nutzer** (Squash); Claude merged nie.
- **UI (Phase 2b):** wird gemeinsam mit dem Nutzer entworfen. Keine UI-Designs oder UI-Code ohne gemeinsamen Entwurf.
- **Tests:** gemeinsame hypothesis-Strategien in `tests/helpers/strategies.py` (importierbar über `pythonpath = ["tests"]`).
- **Neue Session pro Issue;** Stand steht in Issues/PRs und ggf. in der Übergabe-Notiz von `/wrap`.

## Definition of Done
- [ ] Tests für neue Logik (Parser: Roundtrip-Property-Test mit hypothesis)
- [ ] `pytest`, `ruff check`, `ruff format --check`, `mypy` grün
- [ ] Determinismus-Test grün (gleicher Seed ⇒ gleicher Trace-Hash)
- [ ] Doku angepasst (`docs/sdk.md` bei SDK-Änderungen, ARCHITECTURE bei Strukturänderungen)
