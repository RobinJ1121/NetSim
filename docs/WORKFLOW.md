# Workflow – GitHub-Anbindung & Arbeitsweise mit Claude

## 1. GitHub-Anbindung (Claude Code Cloud-Sessions)

### Einrichtung
1. **Repo anlegen** mit README. Cloud-Sessions arbeiten nur mit existierenden Repos.
2. **GitHub verbinden:** auf [claude.ai/code](https://claude.ai/code) dem Onboarding folgen und GitHub autorisieren.
3. **Claude GitHub App installieren:** [github.com/apps/claude](https://github.com/apps/claude/installations/new) → **„Only select repositories“** → nur dieses Repo auswählen. Für private Repos ist das Pflicht; zusätzlich aktiviert es Auto-fix für PRs.
4. **Netzwerkzugriff des Environments auf „Limited“** stellen, damit Paket-Registries (uv/pip) erreichbar sind.
5. **Branch-Protection auf `main`:** PR erforderlich, kein Force-Push, keine Löschung; ab Phase 0 zusätzlich grüne CI. Im Free-Plan nur für öffentliche Repos verfügbar (deshalb ist das Repo öffentlich).
6. **Session starten:** Repo im Repo-Selector wählen, Aufgabe beschreiben.

Alternative: `/web-setup` im lokalen Claude Code CLI überträgt dein `gh`-Token. Dann sind alle Repos erreichbar, die dieses Token erreicht. Das ist mehr Zugriff als nötig, daher ist die App-Variante zu bevorzugen.

### Was Claude dann kann
- Repo in eine isolierte VM klonen, Code ändern, Tests ausführen
- Eigenen Branch pushen. Du prüfst den Diff mit Inline-Kommentaren und erstellst den PR.
- Mit **Auto-fix**: auf CI-Fehler und Review-Kommentare im PR reagieren

### Grenzen & Risiken
- Die GitHub-Credentials bleiben verschlüsselt auf Anthropic-Servern; ein Proxy authentifiziert serverseitig. Sie kommen nie in die VM.
- **Merge-Kontrolle liegt bei dir.** Mit Branch-Protection landet nichts ungeprüft auf `main`.
- Auto-fix-Antworten in PR-Threads erscheinen unter deinem GitHub-Namen, gekennzeichnet als Claude Code. Riskant ist das nur bei Workflows, die durch Kommentare ausgelöst werden.
- `/web-setup`-Tokens ohne `workflow`-Scope: Pushes auf `.github/workflows` können abgelehnt werden (`gh auth refresh -s workflow`).
- Bei Inaktivität wird die VM abgebaut. Der Verlauf bleibt, laufende Hintergrundprozesse nicht.
- Sessions zählen gegen die Plan-Limits.

## 2. Arbeitsweise mit Claude
- **1 Issue = 1 Session = 1 Branch = 1 PR.** Neues Issue ⇒ neue Session. In langen Sessions `/compact`, bei Themenwechsel `/clear` oder eine neue Session.
- **Einstiegs-Prompt:** „Lies CLAUDE.md und docs/ARCHITECTURE.md, setze Issue #N um.“ Für größere Issues den **Plan-Modus** nutzen: erst Plan freigeben, dann editieren.
- **Issues gut zuschneiden:** vertikale Slices, ≤ ~400 Zeilen Diff. Immer mit Akzeptanzkriterien und Prüfbefehl, z. B. „`uv run pytest tests/unit/packets` grün, Roundtrip-Property-Test vorhanden“.
- **CLAUDE.md kurz halten** (< ~100 Zeilen): Befehle, Konventionen, Leitplanke, Verweise. Neue Architekturentscheidungen kommen als ADR nach `docs/adr/NNNN-titel.md`.
- **Lerneffekt sichern:** Eigene Angriffe und Firewall-Engines selbst schreiben und von Claude reviewen lassen. Unbekannte Konzepte erklären lassen, statt nur zu übernehmen.
- **Parallelisieren:** Unabhängige Issues (z. B. Parser und ACL-Engine) können in getrennten Sessions laufen.
- **Kontext für neue Chats:** `PROJECT_SUMMARY.md` mitgeben oder auf das Repo verweisen.

## 3. Branch- & Commit-Strategie
- **GitHub Flow:** `main` ist geschützt; Branches `feat/<issue>-<slug>`, `fix/…`, `docs/…`, `chore/…`. Claude-Cloud-Sessions arbeiten auf ihren vorgegebenen `claude/…`-Branches; das Schema gilt dann für PR-Titel und Commits.
- **Conventional Commits:** `feat(packets): add IPv4 header parsing`, `fix(firewall): …`, `test(core): …`, `docs: …`
- **Squash-Merge** pro PR; PR-Beschreibung verlinkt das Issue (`Closes #N`).
- **Releases:** Tag pro Phase (`v0.1.0` = MVP).

## 4. Tooling & CI (wird in Phase 0 angelegt)
| Zweck | Tool |
|---|---|
| Env/Pakete | uv (`uv.lock` committet) |
| Lint/Format | ruff |
| Typen | mypy --strict |
| Tests | pytest, pytest-cov, hypothesis |
| Hooks | pre-commit |
| CI | GitHub Actions: lint → typecheck → test (Python 3.12, 3.13) |
