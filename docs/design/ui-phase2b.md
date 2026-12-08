# UI-Design Phase 2b (Ergebnis der Design-Runde U0)

- **Datum:** 2026-12-08, Issue [#72](https://github.com/RobinJ1121/NetSim/issues/72)
- **Grundlage:** ADR 0002, ADR 0003; Änderungen an Engine-Regeln in ADR 0004
- **Zuschnitt:** `docs/roadmap/phase2b-issues.md` (E7, E8, U1-U10)

Dieses Dokument hält nur fest, was in der gemeinsamen Runde entschieden wurde. Aussehen im Detail (Farben, Icons, Abstände) entsteht in den UI-Issues, ebenfalls gemeinsam.

## 1. Zielgruppe und Größe

- **Zielgruppe:** eigenes Lernen und Demo, **zusätzlich andere Studierende**. Sie sollen den Designer ohne den Autor bedienen können: Hilfetexte an Feldern und Warnungen, Beispiel-Szenarien, verständliche Fehlermeldungen.
- **Topologiegröße:** bis ca. **30 Geräte**. Kein Gruppieren und keine Spezialbehandlung für große Graphen in 2b.
- **Hilfen in 2b:** Tooltips/Hilfetexte an Feldern und Warnungen; 2-3 Beispiel-Szenarien in `scenarios/` (ein Subnetz mit Hub und Switch, zwei Subnetze mit Router, Firewall). Keine Anleitung als Dokument, kein geführtes Tutorial.

## 2. Schritt-Modus

- **Schrittweite: pro Hop.** Ein Schritt ist ein Frame von Port A nach Port B (`replay.Hop`). Zusätzlich ein **Slider über die Sim-Zeit**. Tabellenänderungen erscheinen bei dem Hop, der sie auslöst. Intern bleibt der Event-Index `k` die Grundlage; die Abbildung Hop -> `k` liefert das Backend.
- **Was animiert wird:** nur der Pfad der **gewählten Nutzeraktion** (z. B. Ping `pc1` -> `server`) inklusive ARP und Antwort. Hintergrundverkehr (`traffic`, `attacks`) läuft in der Simulation mit, wird aber nicht animiert. „Alle Frames mit Filter“ ist ein Kandidat für 2c (zusammen mit der Ereignisliste).
- **Lauflänge:** `duration` wird optional. Ohne sie läuft die Simulation, bis keine Events mehr anstehen, höchstens bis zu einem festen Deckel von **60 s Sim-Zeit oder 1 Mio. Events** (was zuerst eintritt); dann endet der Lauf mit einem Hinweis (Schleife oder Dauerverkehr). Der Deckel steht fest im Code, nicht im Szenario. Details: ADR 0004, Issue E7.

## 3. Konfiguration

- **Nur Formulare** mit festen Feldern. Der Browser schickt das Szenario als **JSON mit genau der YAML-Struktur**; das Backend prüft es mit dem pydantic-Modell und schreibt die YAML-Datei. Die YAML bleibt die einzige Wahrheit (ADR 0002). Kommentare und eigene Formatierung in einer Datei gehen beim Speichern aus dem Designer verloren.
- **YAML-Vorschau:** schreibgeschützt und live im rechten Panel (Tab „YAML“). Direktes Bearbeiten der YAML gibt es im Designer nicht.
- **Lernen durch Fehlkonfiguration:** Nur formal Kaputtes blockiert (keine gültige IP, unbekannter Port, doppelt belegter Link-Endpunkt). Inhaltlich falsche Konfiguration (Gateway außerhalb des Subnetzes, doppelte IP, Next Hop nicht angeschlossen, Interface ohne IP) ergibt **Warnungen**; die Simulation läuft trotzdem und der Ping scheitert realistisch (z. B. Drop `no_route`). Das gilt auch für `netsim run`. Details: ADR 0004, Issue E8.
- **MAC-Adressen:** werden angezeigt, sind in 2b aber nicht editierbar (abgeleitet aus Seed, Knoten und Interface). Editierbare MACs sind ein Kandidat für 2c.
- **Editierbar in 2b:** Name, Interfaces mit IP/Maske, Gateway, Port-Anzahl, Kabel (Bandbreite, Latenz), statische Routen, Firewall-ACL (Regeln hinzufügen, löschen, verschieben; `default_action`).
- **Nicht editierbar in 2b:** `traffic` und `attacks`. Der Designer lädt und speichert sie unverändert (Angriffe im Editor: Phase 2a).

## 4. Bildschirme und Abläufe

### 4.1 Zwei Modi

Der Designer hat zwei Modi, umgeschaltet in der Leiste oben:
- **Bearbeiten:** Geräte, Kabel und Formulare. Es wird nur geprüft; Fehler und Warnungen erscheinen live am Feld und als Zähler in der Leiste.
- **Simulation:** Das Umschalten startet die Simulation. Die Topologie ist gesperrt, der Trace passt also immer zur angezeigten Topologie. Zurück in „Bearbeiten“ verwirft das Ergebnis. Einzige Änderung im Simulations-Modus: Nutzeraktionen (Ping) anlegen, ändern, löschen; jede solche Änderung simuliert neu.

### 4.2 Bearbeiten-Modus

- **Aufteilung:** Leiste oben (Datei, Modus-Schalter, Zähler für Fehler und Warnungen); links die Geräte-Palette; in der Mitte die Arbeitsfläche; rechts das Panel mit den Eigenschaften des gewählten Geräts oder Kabels und dem Tab „YAML“.
- **Palette:** `pc`, `server`, `hub`, `switch`, `router`, `firewall` (ADR 0003). Drag'n'Drop auf die Fläche; Verschieben speichert `pos`.
- **Neue Geräte:** automatischer Name (`pc1`, `sw1`, …), Standard-Interfaces bzw. -Ports (PC/Server `eth0`; Switch/Hub 4 Ports; Router/Firewall 2 Interfaces), **IP leer**. Eine leere IP ist eine Warnung („nicht konfiguriert“); Studierende adressieren selbst.
- **Kabel:** Kabel-Werkzeug aktivieren, Gerät A anklicken, aus der Liste freier Ports wählen, dann Gerät B ebenso. Bandbreite und Latenz bekommen Defaults und sind im Panel änderbar.

### 4.3 Simulations-Modus

- **Leiste unten:** Auswahl der Aktion, Anfang / zurück / vor / Ende (ein Schritt = ein Hop), Slider über die Sim-Zeit.
- **Hop-Text:** darunter eine Zeile pro aktuellem Hop, z. B. `pc1.eth0 -> sw1.p1: ARP request who has 10.0.1.1?`; ein Drop mit Grund in Rot.
- **Animation:** Ein Paket-Symbol läuft auf der Arbeitsfläche über das Kabel des aktuellen Hops.
- **Geräte-Tabellen:** Ein Klick auf ein Gerät zeigt im rechten Panel seine ARP-, MAC- und Routing-Tabelle zum aktuellen Schritt. Einträge, die der aktuelle Hop geändert hat, sind markiert; abgelaufene, noch gespeicherte ARP-Einträge (`expires_ns`) grau. Die MAC-Tabelle zeigt nur MAC -> Port, ein „zuletzt gesehen“ lässt sich aus dem Trace nicht rekonstruieren (ARCHITECTURE §4.3).
- **Ping aus der UI:** Knopf „Ping“, Quell-Host und Ziel-IP wählen. Die Aktion bekommt `at` automatisch (erste bei 0 s, sonst letzte Aktion + 1 s), es wird neu simuliert, und der Schritt-Modus springt zu ihrem Start. Die Aktionsliste steht im Panel; Aktionen sind löschbar, `at` ist änderbar.

### 4.4 Dateien

`netsim ui [ordner]` (Default `scenarios/`). Das Backend listet die YAML-Dateien im Ordner; Öffnen, Speichern, Neu und Speichern unter gibt es nur innerhalb dieses Ordners. Pfade außerhalb (`..`, absolute Pfade, Symlinks nach außen) werden abgelehnt.

## 5. Große Läufe

Gemessen am MVP-Flood (`scenarios/mvp_dos.yaml`, lokal): 496 900 Events, ca. 9 s inklusive Trace-Export, Trace als JSONL 241 MB.
- Der Designer lädt solche Szenarien, simuliert sie vollständig und zeigt Fortschritt und Report.
- Der Trace bleibt im Backend; an den Browser gehen nur Report und Schrittlisten der Aktionen.
- Der Schritt-Modus gilt nur für Aktionen.
- Der Deckel (60 s / 1 Mio. Events) gilt nur für Szenarien **ohne** `duration`. Der MVP-Flood hat `duration: 20s` und wird nur durch sie begrenzt; der Designer zeigt währenddessen den Fortschritt. Wie viel Speicher das Backend braucht, um die ~500 000 Events für `replay` zu halten, ist noch nicht gemessen (U2).
- Weil erst beim Wechsel in den Simulations-Modus simuliert wird, kostet ein großer Lauf nicht bei jeder Änderung Zeit.

## 6. Architektur

- **Stack bestätigt:** FastAPI + Svelte + Cytoscape.js, dazu Vite und TypeScript.
- **Backend** (`netsim.api`): bindet nur an `127.0.0.1` (ADR 0002), gestartet über `netsim ui` mit uvicorn; Tests in-process mit `TestClient`, `pytest-socket` bleibt aktiv.
  - Dateien im Ordner, Validierung (Fehler und Warnungen getrennt, mit Pfad), JSON-Schema.
  - Simulation mit Fortschritt; nach jedem Lauf berechnet `replay` einmal eine **Schrittliste je Aktion**: pro Hop Sim-Zeit, Quell- und Zielport, Kurztext des Frames (aus den Frame-Bytes dekodiert), Zustand, Drop-Grund und die Tabellenänderungen des Hops. Dazu Tabellen je Schritt, Routing-Tabellen und MACs.
- **Browser** (`web/`): zeigt nur an und navigiert lokal in der Schrittliste ohne Anfrage pro Klick. Keine Simulations- oder Replay-Logik in TypeScript (ADR 0003).
- **Build:** Quellcode in `web/`; `npm run build` erzeugt statische Dateien, die beim Paketbau ins Python-Paket kommen (nicht eingecheckt). Entwicklung mit Vite-Devserver und Proxy auf die API.
- **CI:** eigener Job mit `npm ci`, Lint, `svelte-check`, Vitest und Build. Browser-E2E-Tests (Playwright) kommen später.
- **PR-Größe:** `package-lock.json` und generierter Code zählen nicht zur Grenze von ~400 Zeilen.

## 7. Nicht in 2b

Alle Frames mit Filter animieren, Ereignisliste, Paket-Inspektor pro Schicht, editierbare MACs, direktes YAML-Bearbeiten, geführtes Tutorial, Anleitung mit Bildschirmfotos, Playwright-Tests, `traffic`/`attacks` im Editor (2a).
