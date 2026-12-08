# NetSim – Architektur (v0.5)

> Projektname **NetSim** (Python-Paket `netsim`, Repo `RobinJ1121/NetSim`). Lizenz: MIT.
> v0.2 (2026-12-01): Review eingearbeitet – ACL-Fast-Path, Determinismus-Regeln, Label-Propagation, Performance-Budget, MTU/Fragmente/Checksummen, SDK-Typing, Sandbox-Enforcement im eigenen Code, Phase 2 geteilt.
> v0.3 (2026-12-01): Phase 2b (Web-UI mit Topologie-Editor) kommt vor 2a, JSON-Schema-Export in Phase 1 (ADR 0002).
> v0.4 (2026-12-02): Festlegungen aus der Umsetzung von #4–#11 nachgetragen (§4.1, §4.2).
> v0.5 (2026-12-08): Interaktiver Designer mit Schritt-Modus zuerst, Phase 2c, Hub, PC/Server, Layout `pos`, Tabellen-Events (ADR 0003).

## 1. Leitprinzipien

| Prinzip | Konsequenz |
|---|---|
| **Geschlossene Sandbox** | Keine Sockets, keine reale Netzwerk-I/O. Plugins werden beim Laden auf verbotene Imports geprüft (§7.4). |
| **Deterministisch** | Discrete-Event-Simulation mit Seed. Gleicher Seed + gleiche Szenario-Datei ⇒ identischer Trace (Hash-Test in CI). |
| **Bytes auf dem Draht** | Geräte erhalten **nur Bytes** und parsen selbst. Fuzzing trifft echten Parser-Code. |
| **Ground Truth getrennt** | Jeder Frame trägt Metadaten (`label = attack:<id> \| legit:<flow> \| infra`), die **nur** der Auswertung sichtbar sind, nie den Geräten. Technisch erzwungen: Labels liegen im `Envelope` des Simulators, Geräte erhalten nur `bytes` (§4.1). Dadurch werden Firewall- und IDS-Bewertung ehrlich (keine „Schummel-Labels“). |
| **Beobachtung ≠ Logik** | Simulationslogik emittiert `TraceEvent`s auf einen Event-Bus; Metrics, Logger, Web-Replay und PCAP sind reine Subscriber. |

## 2. Simulationsumfang

| Layer | Phase 1 (MVP) | Später |
|---|---|---|
| L2 | Ethernet II, MAC-Learning-Switch, ARP; ab 2b Hub als Repeater ohne Kollisionsmodell (#58) | VLAN (802.1Q), MAC-Flooding/ARP-Spoofing als Angriffe |
| L3 | IPv4, statisches Routing (Longest Prefix Match), TTL, ICMP Echo/Unreachable/Time-Exceeded | NAT, IPv6, OSPF-light |
| L4 | UDP | TCP-Zustandsmaschine mit SYN-Backlog (Phase 2a) |
| L7 | Abstrakte Services: `udp_echo` | DHCP, DNS (Kandidaten 2c); HTTP-artiger Request/Response-Service mit eigenem Parser (Fuzz-Ziel) |

**Ressourcenmodell (Grundlage für DoS):**
- **Link:** Bandbreite (bps) + Latenz; Sendeverzögerung = `len·8/bw`; Egress-Queue (Drop-Tail, N Pakete). Damit ist Link-Sättigung möglich.
- **Knoten-CPU:** Ingress-Verarbeitungsqueue mit Servicerate `cpu_pps` und Kapazität. Überlauf → Drop `cpu_queue_full`. Das modelliert Ressourcenerschöpfung.
- **ACL-Fast-Path:** Firewalls prüfen die Ingress-ACL **vor** der CPU-Queue (Header-Parsing + Regelvergleich gelten als Hardware-Pfad ohne `cpu_pps`-Kosten). Verworfene Pakete belasten die CPU nicht; so schützt eine `deny`-Regel die Firewall selbst und alles dahinter.
- **TCP (Phase 2a):** begrenzter SYN-Backlog + Connection-Table.

**MTU, Fragmente, Checksummen:**
- MTU pro Interface, Default 1500 Byte. Frames über MTU + 14 Byte Ethernet-Header werden beim Senden verworfen (`drop(mtu_exceeded)`), auch bei `send_raw`.
- IPv4-Fragmente (MF gesetzt oder Offset ≠ 0) werden bis Phase 3 von allen Geräten verworfen (`drop(fragment_unsupported)`). Fragmentierung, Reassembly und Fragment-basierte Firewall-Evasion kommen mit Phase 3.
- Geräte prüfen IPv4-, ICMP- und UDP-Checksummen (UDP-Checksumme 0 = keine) und verwerfen falsche (`drop(bad_checksum)`). Für den Fuzzer gibt es `packets.fix_checksums(frame) -> bytes`, damit Mutationen hinter die Checksummenprüfung gelangen.

**Zeit:** interne Sim-Zeit als `int` Nanosekunden (keine Float-Drift). Die SDK-API nimmt Sekunden (`float`) und konvertiert einmalig per `round(s * 1e9)`.

**Determinismus-Regeln:**
- Periodische Timer werden auf **absolute** Zeitpunkte gelegt: `t_k = start + round(k · interval · 1e9)`. Rundungsfehler summieren sich dadurch nicht auf (z. B. bei 3000 pps).
  Der erste Tick ist `k = 1` (eine Periode nach `start`), `until` ist inklusiv: 3000 pps über 1 s ergeben genau 3000 Ticks. Der nächste Tick wird erst nach dem Callback eingeplant. `Simulator.run(until)` führt Events genau bei `until` noch aus und stellt die Uhr danach auf `until`. `Simulator.run_until_idle(until, max_events)` (#73) läuft, bis keine aktiven Events mehr anstehen; die Uhr bleibt dann beim letzten Callback. Nur wenn danach noch Events nach `until` anstehen, geht sie auf `until`. Rückgabe: `"time"` oder `"events"`, falls ein Limit den Lauf beendet hat, sonst `None`.
- Abgeleitete Seeds (pro Angriff, pro Traffic-Flow, pro Gerät) entstehen aus `int.from_bytes(sha256(f"{seed}:{scope}:{name}").digest()[:8], "big")`. Nie `hash()` (abhängig von `PYTHONHASHSEED`).
- Keine Iteration über `set`s oder unsortierte Strukturen, wenn die Reihenfolge Events beeinflusst; Gleichzeitigkeit wird über den Sequenzzähler der Event-Queue aufgelöst.
- Trace-Hash: kanonisches JSON pro Event (`sort_keys=True`, `separators=(",", ":")`, Zeiten als `int` ns, keine Floats) → SHA-256. Ein `TraceHasher`-Subscriber berechnet ihn im Speicher; die JSONL-Datei ist dafür nicht nötig. Die CI vergleicht den Hash zwischen Python 3.12 und 3.13.
  Festlegungen (#5): Felder mit `None` und leere `data` fehlen im JSON, Frame-Bytes stehen als Hex-String in `frame`, Floats werden abgelehnt. Der Hash läuft über `Zeile + "\n"` je Event und entspricht damit SHA-256 der JSONL-Datei ohne ihre Kopfzeile `{"format":"netsim-trace","version":3}` (Version 2 seit #59: `arp_update`, `mac_update`; Version 3 seit #60: `action`). Subscriber dürfen selbst keine Events senden.

## 3. Modulübersicht

```mermaid
flowchart LR
  subgraph Input
    TOPO[Szenario-YAML<br/>Topologie + Traffic + Angriffe]
    PLUG[Angriffs-Plugins<br/>builtin + eigene]
  end
  TOPO --> LOADER[topology.loader<br/>pydantic-Validierung]
  LOADER --> NET[Network<br/>Devices, Links]
  PLUG --> SDKL[sdk.loader + guard]
  SDKL --> RUNNER[AttackRunner]
  NET <--> CORE[core.Simulator<br/>Event-Queue, Clock, RNG]
  RUNNER <--> CORE
  TRAFFIC[traffic.Generator<br/>legitimer Traffic] <--> CORE
  CORE -- TraceEvents --> BUS[core.EventBus]
  BUS --> MET[analysis.Metrics]
  BUS --> LOG[JSONL-Trace]
  BUS -.Phase 2b.-> WEB[replay + api + Web-UI<br/>Editor, Schritt-Modus]
  WEB -.speichert.-> TOPO
  BUS -.Phase 3.-> PCAP[PCAP-Writer]
  MET --> REP[analysis.Report<br/>JSON + Markdown/HTML]
```

| Paket | Verantwortung |
|---|---|
| `core` | `Simulator` (heapq-Event-Queue, Tie-Break über Sequenzzähler), `EventBus`, `TraceEvent`-Typen, abgeleitete Seeds |
| `packets` | Header-Dataclasses (`Ethernet`, `ARP`, `IPv4`, `ICMP`, `UDP`, später `TCP`) mit `pack() -> bytes` / `unpack(bytes)`, Checksummen. Ungültige Eingaben erzeugen **ausschließlich** `ParseError(layer, offset, reason)`. |
| `net` | `Interface` (MAC, IP/Prefix, Egress-Queue), `Link` (Full-Duplex, bw, Latenz) |
| `devices` | `Node`-Basis (CPU-Queue, Interfaces), `Host`, `Switch`, `Hub` (ab 2b), `Router`, `Firewall`; `IDS` (Phase 2a: nur visuell, `NullSensor`) |
| `stack` | ARP-Cache + Pending-Queue, IPv4-Forwarding/Delivery, ICMP, UDP-Sockets, später TCP |
| `services` | `Service`-Basis (Port → Handler), `udp_echo` |
| `firewall` | `Rule`-Modell, `RuleEngine`-Protokoll, `StatelessAcl` (First-Match, Implicit Deny), Hit-Counter |
| `traffic` | Legitime Flows (Rate, Ziel, Port) inkl. Antwortmessung, Basis für „Verfügbarkeit“ |
| `topology` | YAML-Schema (pydantic v2), Loader, Validierung (IPs, Link-Endpunkte, Namen), JSON-Schema-Export für die UI, Layout `pos`; ab 2b Nutzeraktionen |
| `sdk` | `Attack`-Basisklasse, `AttackContext`, `NetworkView`, Plugin-Loader, Import-Guard |
| `attacks` | Builtins: `udp_flood` (P1), `syn_flood`, `ddos` (P2a), `fw_probe`, `fuzzer` (P3) |
| `analysis` | Metrik-Aggregation, Report-Builder |
| `cli` | `netsim run`, `netsim trace`, `netsim validate`, `netsim schema`, `netsim attacks list` (Typer + Rich); `netsim ui` ab Phase 2b |
| `run` | `run_scenario()`: ein Lauf end-to-end (Netz, Traffic, Angriffe, `Metrics`, Trace-Hash); vom CLI genutzt, später von #22 und der API |
| `replay` | `Replay(events)`: ARP-Caches und MAC-Tabellen nach den ersten `k` Events (`tables_at`), Hops einer Nutzeraktion aus der `cause`-Kette (`path`, `hops_at`); `routing_tables(net)` aus dem gebauten Netz. Reine Python-Logik für die API (ADR 0003, §4.3) |
| `api`, `web/` | Phase 2b: FastAPI (nur `127.0.0.1`) + Svelte + Cytoscape.js; Topologie-Editor lädt und speichert die Szenario-YAML, Schritt-Modus mit animierten Paketen und Geräte-Tabellen. Entscheidungen: `docs/design/ui-phase2b.md`; Backend liefert je Aktion eine Schrittliste, der Browser zeigt nur an. |

## 4. Paket-Lebenszyklus

```mermaid
sequenceDiagram
  participant A as Sender (Host/Attack)
  participant IF as Egress-Interface
  participant L as Link
  participant D as Empfänger-Device
  A->>IF: Frame (bytes + meta)
  alt Egress-Queue voll
    IF-->>A: TraceEvent drop(queue_full)
  else
    IF->>L: tx nach Sendeverzögerung
    L->>D: rx nach Latenz (nur bytes, Envelope bleibt beim Simulator)
    D->>D: parse(bytes) + Checksummen
    alt ParseError
      D-->>D: drop(parse_error) + TraceEvent
    else Unerwartete Exception
      D-->>D: device_crash, Knoten down für restart_time (Fuzzing-Finding)
    else Firewall: ACL in = deny (Fast-Path, vor CPU)
      D-->>D: drop(acl_deny) + acl_hit
    else CPU-Queue voll
      D-->>D: drop(cpu_queue_full)
    else ok
      D->>D: Routing/Switching → ACL out → Egress | lokale Zustellung
    end
  end
```

Jeder Schritt emittiert ein `TraceEvent` (`frame_tx`, `frame_rx`, `drop{reason}`, `acl_hit{rule_id, action}`, `parse_error`, `device_crash`, `service_rx`, `service_tx`, `flow_tx`, `flow_rx`, `finding`, `attack_log`, `arp_update`, `mac_update`, `action` (§4.3)) mit `trace_id`, Sim-Zeit, Knoten und Ground-Truth-Label.

Switches haben keine CPU-Queue: Switching gilt als Hardware-Pfad und ist nur durch Link-Bandbreite und Egress-Queues begrenzt. Router, Firewalls und Hosts haben eine CPU-Queue; Default-`cpu_pps` pro Gerätetyp: Host 2 000, Router 50 000, Firewall 50 000 (im Szenario überschreibbar).

### 4.1 Envelope und Label-Propagation

- Der Simulator transportiert `Envelope(frame: bytes, meta: FrameMeta)`. Geräte-Code bekommt über `Node.process(iface: str, frame: bytes)` **nur** die Bytes; `FrameMeta` (Label, `trace_id`, Ursache) ist für Geräte nicht erreichbar.
- **Kausale Vererbung:** Während der Simulator ein Envelope an ein Gerät zustellt, gilt dessen Label als „aktuelle Ursache“. Jeder Frame, den das Gerät in diesem Handler sendet, erbt dieses Label und bekommt `cause = <trace_id>`. Das deckt Weiterleitung mit neuem L2-Header, ICMP-Antworten (Echo Reply, Unreachable, Time Exceeded), UDP-Echo-Antworten und ARP-Requests ab, die ein wartendes Paket auslöst.
- Frames aus Timern erben das Label ihres Eigentümers: Traffic-Generator `legit:<flow>`, Angriff `attack:<id>`. Spontane Geräte-Aktionen ohne Ursache (z. B. ARP-Refresh) bekommen `infra`.
- **Umsetzung (`net.FrameContext`):** `Interface.send(frame)` nimmt kein Label; es holt `FrameMeta` beim Kontext. Jeder **Sendeversuch** bekommt eine neue `trace_id`, auch ein verworfener. `delivering(meta)` setzt die Ursache während der Zustellung, `acting_as(label)` das Label für Timer-Aktionen.
- **Aufgeschobene Frames:** `snapshot()` liefert ein undurchsichtiges `CauseToken`, `restore(token)` macht es wieder aktuell. Die CPU-Queue und ARP-Warteschlangen nutzen das, damit wartende Pakete ihr **eigenes** Label behalten (nicht das der ARP-Antwort).
- **Events ohne aktuellen Frame:** `Node.drop()`/`trace()` außerhalb der Verarbeitung bekommen eine neue `trace_id` und das aktuelle Label (`acting_as` oder `infra`), z. B. `arp_timeout` für ein Paket des Traffic-Generators.

### 4.2 Festlegungen aus der Umsetzung (Phase 1)

**Zeit und Warteschlangen**
- Sendeverzögerung `len·8/bw` ganzzahlig in ns, kaufmännisch gerundet. `frame_tx` beim Beginn der Übertragung (mit Frame-Bytes), `frame_rx` bei vollständiger Ankunft.
- Queue-Kapazitäten zählen **wartende** Frames, nicht den, der gerade übertragen bzw. bearbeitet wird. Defaults: Egress-Queue 64, CPU-Queue 128.
- CPU: `round(1e9 / cpu_pps)` ns pro Frame; `process()` läuft am **Ende** der Bearbeitung. Ohne `cpu_pps` (Switch) sofort.
- Periodische Timer: siehe §2 (`k` ab 1, `until` inklusiv).

**Pakete**
- `ParseError` erbt bewusst **nicht** von `ValueError`; `ValueError` ist für Fehler beim *Bauen* von Paketen reserviert.
- Ethernet II ohne FCS und ohne Auffüllen auf 60 Byte; 802.3-Längenfeld ⇒ `ParseError`, unbekannter EtherType bleibt erhalten.
- Falsche Checksumme ist **kein** `ParseError`: `checksum_valid=False` ⇒ Gerät meldet `drop(bad_checksum)`. `checksum=None` beim Bauen = berechnen, fester Wert wird unverändert gesendet. UDP: empfangene 0 = keine Checksumme, berechnete 0 wird als `0xFFFF` gesendet.
- `parse_frame()` parst Fragmente nur bis IPv4 (`l4=None`); ein fehlerhafter Layer verwirft den ganzen Frame.

**Geräte und Stack**
- MACs ohne Vorgabe: deterministisch aus dem Seed (SHA-256), Unicast, lokal verwaltet.
- Switch: MAC-Aging 300 s, Flooding nur auf Ports mit Link, Ziel am Eingangsport ⇒ `drop(same_port)`.
- ARP: Cache 60 s, Lernen nach RFC 826 (nur Nachrichten an uns oder bestehende Einträge, keine Probes), max. 3 wartende Pakete pro Ziel, 3 Requests im Abstand von 1 s, dann `drop(arp_timeout)` je Paket.
- Host: Empfangsreihenfolge `parse_error` → `bad_checksum` → `not_for_me` (MAC) → ARP → `unsupported_ethertype` → `fragment_unsupported` → `not_for_me` (IP) → ICMP/UDP, sonst `proto_unsupported`. Geschlossener UDP-Port ⇒ ICMP Port Unreachable. Ephemere Ports deterministisch ab 49152.

**Drop-Gründe bisher:** `mtu_exceeded`, `no_link`, `queue_full`, `cpu_queue_full`, `same_port`, `arp_queue_full`, `arp_timeout`, `no_route`, `bad_checksum`, `not_for_me`, `unsupported_ethertype`, `fragment_unsupported`, `proto_unsupported`, `ttl_exceeded`, `acl_deny`. Ungültige Bytes erzeugen das eigene Event `parse_error` (mit `layer`, `offset`, `detail`).

**Services:** `Service.install(host)` bindet einen UDP-Port; Unterklassen implementieren nur `handle(src, sport, payload) -> bytes | None` (TCP-Services ab Phase 2a). `service_rx` bei jedem Datagramm, `service_tx` nur, wenn eine Antwort wirklich gesendet wurde; Felder `service, port, peer, sport, size`, Label vom Request. Keine eigene Bearbeitungszeit, die CPU-Queue des Hosts deckt das ab. Registry `services.SERVICES` (`kind` → Klasse) für den Loader.

**Offen:** Geräte-Crash (`device_crash`, Knoten down für `restart_time`) ist noch nicht umgesetzt; das Abfangen von Exceptions würde Programmierfehler verstecken. Geplant zusammen mit dem Fuzzer (Phase 3).

### 4.3 Schritt-Modus und Tabellen-Events (Phase 2b)

- **Aufzeichnen statt live (ADR 0003):** Ein Lauf wird vollständig simuliert, die UI navigiert im Trace vor und zurück. Jede Änderung an Topologie oder Konfiguration simuliert neu von vorn. Nutzeraktionen (z. B. Ping) stehen mit Sim-Zeitpunkt im Szenario, damit der Trace-Hash deterministisch bleibt.
- **Tabellen-Events (umgesetzt, #59):** Geräte melden jede Änderung ihrer dynamischen Tabellen; `replay` baut daraus den Zustand zu jedem Event-Index nach. Die Events tragen Trace-ID, Label und `cause` des Frames, der die Änderung ausgelöst hat; ein `expired` aus einem Sendepfad ohne Frame (z. B. Timer eines Traffic-Generators) bekommt wie jedes Event dort eine eigene Trace-ID.

  | Event | `data` | wann |
  |---|---|---|
  | `arp_update` | `change=new`, `iface`, `ip`, `mac`, `expires_ns` | ARP-Nachricht legt einen Eintrag an (Request an uns, Reply) |
  | | `change=updated`, …, `old_mac` nur bei MAC-Wechsel | bestehender Eintrag neu gelernt, auch reine TTL-Auffrischung |
  | | `change=expired`, `iface`, `ip`, `mac` | abgelaufener Eintrag wird im Sendepfad entfernt |
  | `mac_update` | `change=learned`, `mac`, `port` | neue Quell-MAC |
  | | `change=moved`, `mac`, `port`, `old_port` | Quell-MAC an einem anderen Port |
  | | `change=aged`, `mac`, `port` | gealterter Eintrag wird beim Weiterleiten entfernt |

  - **Ablauf wird gemeldet, wenn das Gerät ihn bemerkt**, nicht per Timer: Es kommen keine Events in die Queue, Läufe bis zur leeren Queue enden wie zuvor. Bis dahin bleibt ein abgelaufener Eintrag gespeichert; der Trace beschreibt genau diesen gespeicherten Zustand (`Arp.entries`, `Switch.entries`). `expires_ns` erlaubt der UI, veraltete ARP-Einträge zu markieren. Ein abgelaufener, noch gespeicherter Eintrag, der neu gelernt wird, ergibt `updated` bzw. (Switch) `moved` oder nichts.
  - **Lesen hat keine Nebenwirkung:** `Arp.lookup`, `Switch.lookup`, `Switch.mac_table` und `view.arp_lookup` filtern abgelaufene Einträge nur aus; entfernen und melden darf nur der Datenpfad (`Arp.send_ip`, `Switch.process`).
  - **Auffrischen am selben Port meldet der Switch nicht** (sonst ein Event pro Frame); ARP-Nachrichten sind selten, jede Auffrischung kommt als `updated`.
  - Hub (lernt nichts) und Firewall (ARP über `Router`) brauchen keinen eigenen Code.
- **Nutzeraktionen (umgesetzt, #60):** Zum Zeitpunkt `at` emittiert der Host ein `action`-Event (`data`: `id`, `type`, `dst`; Label `action:<id>`) und sendet den Ping mit diesem Event als Ursache. ARP-Request, das wartende IP-Paket, Retries, Weiterleitungen, `acl_hit`/`drop`, Tabellen-Events und die Antwort hängen damit alle über `cause` an dieser Wurzel. `analysis.PathTracer(action_id)` (Subscriber) bzw. `packet_path(events, action_id)` sammelt in einem Durchlauf jedes Event, dessen `trace_id` schon zum Pfad gehört oder dessen `cause` darauf zeigt; `netsim trace SZENARIO AKTION` zeigt den Pfad als Tabelle. `Metrics` zählt `action:`-Labels als `infra`: Ein Test-Ping vom Angreifer, der an Regel 10 endet, ist kein False Positive. Szenarien ohne `actions` ergeben denselben Trace wie zuvor.
- **Statische Konfiguration** (Routing-Tabelle inkl. direkt verbundener Netze) kommt nicht in den Trace; `replay.routing_tables(net)` liest sie aus dem gebauten Netz: Router und Firewalls ihre `RoutingTable` (`connected`/`static`, längstes Präfix zuerst), Hosts ihre Netze plus `default` über `gateway` wie in `Host.route`. Switches und Hubs routen nicht.
- **Replay (umgesetzt, #61):** `Replay(events)` beobachtet nur; Trace-Hash und Determinismus bleiben unberührt.
  - **Index `k`** heißt „nach den ersten `k` Events“ (`0 ≤ k ≤ len`, `k = 0` ist der Start). Ein Event an Position `i` wirkt also ab `k = i + 1`.
  - **Tabellen:** Der Konstruktor merkt sich nur die Positionen der Tabellen-Events; `tables_at(k)` sucht die Grenze per `bisect` und wendet nur diese an. Der Aufwand hängt von der Zahl der Tabellenänderungen ab, nicht von der Trace-Länge. ARP ist exakt (inkl. `expires_ns` und noch gespeicherter abgelaufener Einträge), die MAC-Tabelle nur MAC → Port: Auffrischen am selben Port wird nicht gemeldet, „zuletzt gesehen“ lässt sich daher nicht rekonstruieren. Ein unbekanntes `change` ist ein `ValueError`. Der Property-Test vergleicht für jedes `k` mit dem echten Gerätezustand (MAC-Aging dort verkürzt, sonst frischt ARP jeden Eintrag vor 300 s auf).
  - **Paketwege:** `analysis.CauseTree` ist die gemeinsame Hülle über die `cause`-Kette, `PathTracer` nutzt sie mit dem `action`-Event als Wurzel. `path(action_id)` macht daraus **Hops**, einen pro Sendeversuch (`trace_id`): `frame_tx` mit dem zugehörigen `frame_rx` und ggf. `drop`/`parse_error`. Fluten ergibt einen Hop pro Port. Ein Drop nach `frame_rx` passiert im Empfänger (`not_for_me`, `acl_deny` oder `arp_timeout` für ein Paket, das er wegen dieses Frames senden wollte: Weiterleitung, ICMP-Fehler, Antwort); es zählt nur der erste Drop. ein Sendeversuch, der nie auf die Leitung kam (`no_route`, `queue_full`, …), ist ein Hop ohne Frame. `hops_at(action_id, k)` liefert die bis `k` begonnenen Hops; `Hop.state_at(k)` sagt `in_flight`, `received` oder `dropped`. Die UI schreitet pro Hop, dazu ein Slider über die Sim-Zeit (`docs/design/ui-phase2b.md`).
- **Trace-Format Version 2 (umgesetzt, #59):** Die Kopfzeile trägt `"version":2`. Die Änderung ist rein additiv: Ohne `arp_update`/`mac_update` ergibt der MVP-Trace genau den Hash von Version 1 (Test in `test_mvp_acceptance.py`); der Report bleibt byte-gleich.
- **Hub (umgesetzt, #58):** Repeater auf Schicht 1 ohne MAC-Learning und ohne CPU-Queue; jeder Frame geht im Moment des Empfangs an alle anderen Ports mit Link. Der Hub parst nicht: Auch ungültige Bytes werden weitergegeben, er erzeugt weder `parse_error` noch `drop` und keine eigenen Events, nur `frame_rx`/`frame_tx` seiner Ports. Kein Kollisionsmodell (CSMA/CD) und kein Schleifenschutz: Eine Schleife aus Hubs flutet bis zum Ende des Szenarios, wie Broadcasts in einer Switch-Schleife.

## 5. Topologie-/Szenario-Format (Beispiel MVP)

```yaml
name: mvp-dos
seed: 42
duration: 20s

nodes:
  attacker: {type: host, ifaces: {eth0: 10.0.1.66/24}, gateway: 10.0.1.1}
  client:   {type: host, ifaces: {eth0: 10.0.1.20/24}, gateway: 10.0.1.1}
  sw1:      {type: switch, ports: 4}
  fw1:
    type: firewall
    ifaces: {outside: 10.0.1.1/24, inside: 10.0.2.1/24}
    acl:
      outside.in:
        - {id: 10,  action: deny,   src: 10.0.1.66/32, comment: "Angreifer blocken"}
        - {id: 900, action: permit, proto: udp, dst: 10.0.2.10/32, dport: 7}
        - {id: 901, action: permit, proto: icmp}
      # Implicit deny am Ende
  server:
    type: host
    ifaces: {eth0: 10.0.2.10/24}
    gateway: 10.0.2.1
    cpu_pps: 2000
    services: [{kind: udp_echo, port: 7}]

links:
  - {a: attacker.eth0, b: sw1.p1, bandwidth: 100Mbps, latency: 1ms}
  - {a: client.eth0,   b: sw1.p2, bandwidth: 100Mbps, latency: 1ms}
  - {a: sw1.p3,        b: fw1.outside, bandwidth: 1Gbps, latency: 0.5ms}
  - {a: fw1.inside,    b: server.eth0, bandwidth: 1Gbps, latency: 0.5ms}

traffic:
  - {id: web, from: client, to: 10.0.2.10, proto: udp, dport: 7, rate_pps: 50}

attacks:
  - plugin: udp_flood
    controls: [attacker]
    start: 5s
    duration: 10s
    params: {target: 10.0.2.10, dport: 7, rate_pps: 8000, payload_size: 512}
```

**MVP-Abnahmeszenario:** Ohne Regel 10 bricht die Verfügbarkeit von `web` während des Angriffs deutlich ein (CPU-Queue des Servers läuft über). Mit Regel 10 bleibt sie bei ≈100 %. Der Report zeigt die Hits von Regel 10.

**Abnahme (#22):** `tests/integration/test_mvp_acceptance.py` (Marker `slow`) fährt das Szenario unverändert über `run_scenario()`:
- Mit Regel 10 bleibt `web` in allen Fenstern bei 100 %. Regel 10 verwirft jedes Angriffspaket, das den Angreifer verlässt (79.973 von 79.999; 26 verwirft schon der Angreifer mit `arp_queue_full`), nichts kommt am Server an. FP/FN 0, Regel 901 ungenutzt.
- Ohne Regel 10 fällt `web` während des Angriffs auf 0,4 % (2 von 500) und erholt sich danach (246 von 250). Die CPU-Queue des Servers verwirft Angriffs- und legitime Pakete.
- Determinismus: Ein zweiter Lauf im selben Prozess liefert denselben Trace-Hash und ein byte-identisches `report.json`. Der Hash des Laufs mit Regel 10 ist fest im Test eingetragen; so muss die CI auf Python 3.12 und 3.13 bitgleich simulieren. Der Markdown-Report dieses Laufs liegt als [`docs/examples/mvp_dos_report.md`](examples/mvp_dos_report.md) und wird vom selben Test geprüft.

**Festlegungen zum Format (#16):** Die Datei liegt als `scenarios/mvp_dos.yaml` im Repo.
- **Einheiten sind Pflicht** für Zeiten (`s`, `ms`, `us`, `ns`) und Bandbreiten (`bps`, `kbps`, `Mbps`, `Gbps`, Faktor 1000). Geparst wird mit `Decimal` zu `int` ns/bps; Werte, die keine ganzen ns/bps ergeben, sind ein Fehler. Zahlen ohne Einheit (`20`) werden abgelehnt.
- `nodes.<name>.type` wählt das Modell (`host`, `pc`, `server`, `switch`, `hub`, `router`, `firewall`); unbekannte Felder sind überall ein Fehler (`extra="forbid"`). Fehlt `cpu_pps`, gilt der Default des Gerätetyps. Router/Firewall: `routes: [{prefix, via}]`, Firewall zusätzlich `acl`, `default_action`, `engine` und `engine_params` (§6).
- Prüfungen über mehrere Felder (Link-Endpunkte inkl. Switch- und Hub-Ports `p1…pN`, ein Link pro Interface, eindeutige IPs, Gateway/Next Hop im angeschlossenen Netz, Verweise von `traffic`/`attacks` auf Hosts aller drei Typen) laufen nur im Backend und melden alle Probleme gesammelt mit Pfad. Das JSON-Schema (`netsim schema`) beschreibt nur Struktur und Typen.
- `traffic`: optional `start` (Default 0s), `stop` (inklusiv, Default Szenario-Ende bzw. Deckel), `count`, `payload_size` (Default 32, die ersten 4 Byte tragen die Sequenznummer) und `timeout` (Default 1s). `count: 1` sendet genau ein Paket bei `start`.
- `attacks` werden bisher nur validiert; die `params` eines Angriffs prüft der Plugin-Loader gegen das `params_model` des Plugins.
- Layout (#56): Jeder Knoten hat das optionale Feld `pos: {x, y}` für den Editor. `x` und `y` sind Pflicht, wenn `pos` gesetzt ist, und strikt ganzzahlig (`"5"`, `5.0`, `true` sind Fehler); negative Werte sind erlaubt, eine Obergrenze gibt es nicht. Die Engine ignoriert `pos`: Ein Szenario mit und ohne `pos` liefert denselben Trace-Hash.
- Knotentypen (#57): `pc` und `server` haben dieselben Felder wie `host` (ein Modell `HostNode`) und werden als `Host` gebaut; `host` bleibt gültig. Der Typ bleibt im Modell erhalten, damit der Editor ihn beim Speichern zurückschreibt. Die Engine unterscheidet die drei nicht: gleiche Topologie ⇒ gleicher Trace-Hash.
- Hub (#58): `type: hub` mit `ports: N` (Default 4, 1…1024) wie beim Switch, Ports `p1…pN`, keine IP-Felder. Gebaut wird ein `Hub` (§4.3).
- `topology.build_network(scenario)` erzeugt `Simulator(seed)`, Geräte, Links, Routen, ACL-Engine und Services. Fehler, die erst die Geräte erkennen (z. B. eine statische Route gleich einem angeschlossenen Netz), kommen als `ScenarioError`.

- Nutzeraktionen (#60, ADR 0003): `actions: [{id, type: ping, at, from, to, payload_size}]`. `from` ist ein Host, `at` liegt vor dem Szenario-Ende (ohne `duration`: vor dem Deckel), `id` ist eindeutig, `payload_size` hat den Default 32 (0…1472). Jede Aktion sendet genau einen ICMP Echo Request (`ident` = Position in der Liste + 1, `seq` 1). Weitere Typen (UDP, #40) kommen als Union über `type` dazu. Ablauf und Trace siehe §4.3.
- `duration` optional (#73, ADR 0004): Ohne `duration` läuft `run_scenario()`, bis keine Events mehr anstehen, höchstens bis zum festen Deckel von 60 s Sim-Zeit (`MAX_RUN_NS`) oder 1 Mio. Simulator-Callbacks (`MAX_RUN_EVENTS`, keine Trace-Events), je nachdem, was zuerst eintritt. Der Deckel steht im Code, nicht im Szenario. `Scenario.end_ns` ist `duration` oder 60 s; dagegen prüfen `actions[].at` und `traffic[].start`. `traffic` ohne `stop` und ohne `count` sendet ohne Ende und läuft so immer in den Zeit-Deckel. Endet ein Lauf am Deckel, während noch Events anstehen, trägt `RunResult.cap` `"time"` oder `"events"`, und `netsim run` sowie `netsim trace` geben einen Hinweis aus; einen Trace-Event dafür gibt es nicht. `Report.duration_ns` ist dann `None`, `now_ns` der Zeitpunkt des letzten Callbacks (bzw. 60 s am Zeit-Deckel). Requests, deren Timeout danach läge, zählen deshalb als `pending`, nicht als verloren. Szenarien mit `duration` laufen unverändert (gleicher Trace-Hash).

## 6. Firewall

- **Regel:** `id, action (permit|deny), proto (any|icmp|udp|tcp), src/dst (CIDR), sport/dport (Port oder Range), icmp_type?, comment`.
- **Bindung:** pro Interface und Richtung (`<iface>.in` / `<iface>.out`), wie Cisco-ACLs.
- **Semantik:** First-Match; Default-Action konfigurierbar (Default: deny).
- **Erweiterbar:** `RuleEngine`-Protokoll. Eigene Engines (z. B. Rate-Limit, Geo-Blocklist, später stateful) werden wie Angriffe als Plugin registriert (Entry-Point-Gruppe `netsim.firewall_engines`).

```python
class RuleEngine(Protocol):
    def evaluate(self, pkt: ParsedPacket, iface: str, direction: Direction) -> Verdict: ...
    # Verdict(action: Action, rule_id: str | None)
```

**Festlegungen `StatelessAcl` (Phase 1):**
- Regeln sind pydantic-Modelle (`Rule`, `PortRange`); Ports als `80` oder `"1000-2000"`, CIDR ohne gesetzte Host-Bits.
- Ports nur mit `proto: udp|tcp`, `icmp_type` nur mit `proto: icmp`. `tcp` mit Ports wird bis zum TCP-Parser (Phase 2a) beim Laden abgelehnt. Doppelte Regel-IDs pro Bindung sind ein Fehler.
- Keine passende Regel ⇒ `default_action` mit `rule_id=None`. Interface/Richtung ohne ACL ⇒ ungefiltert (permit). Frames ohne IPv4 (ARP) werden nie gefiltert.
- Fragmente: `parse_frame` parst bei Fragmenten kein L4, daher passen Regeln mit Port- oder ICMP-Kriterien nie auf Fragmente, Regeln nur mit IP-Kriterien schon. Das ist eine bewusste Evasion-Lücke (Lernziel für `fw_probe`, Phase 3).
- `hits[(binding, rule_id)]` zählt jede Entscheidung, die Default-Action unter `rule_id=None`. Das `acl_hit`-Event emittiert das Firewall-Gerät, nicht die Engine.
- **Eigene Engines:** Im Szenario wählt `engine: <name>` (Default `stateless_acl`) eine Engine-Factory, `engine_params` gehen an sie. Eine Factory nimmt eine `EngineConfig(acl, default_action, params)` und liefert eine `RuleEngine` (eine Klasse mit diesem `__init__` reicht). Quellen: `firewall.BUILTIN_ENGINES` und die Entry-Point-Gruppe `netsim.firewall_engines` (`sdk.discover_engines`, mit Import-Guard; erster Name gewinnt). `build_network(..., engines=)` meldet unbekannte Engines, ungültige `engine_params` und Rückgaben ohne `evaluate` als `ScenarioError` (`nodes.<fw>.engine[_params…]`). `stateless_acl` lehnt `engine_params` ab.

**Firewall-Gerät (`devices.Firewall`, erbt von `Router`):**
- `in`-ACL im Fast-Path (`Node.ingress_filter`, vor der CPU-Queue); gilt auch für Pakete an die Firewall selbst. Frames mit `ParseError` werden ebenfalls schon dort verworfen (`parse_error`).
- `out`-ACL nach der Routing-Entscheidung, nur für weitergeleitete Pakete; selbst erzeugte Pakete (ICMP-Antworten/-Fehler) werden nicht gefiltert. Geprüft wird das Eingangspaket (nur die TTL unterscheidet sich).
- Jede gefilterte Entscheidung ⇒ `acl_hit{binding, action, rule_id?}` (`rule_id` fehlt bei der Default-Action); `deny` zusätzlich `drop(acl_deny)`. Ungefiltert (`Verdict.filtered=False`, z. B. ARP oder keine ACL) ⇒ kein Event.

- **IDS (Phase 2a, ADR 0003):** Knotentyp `ids` bzw. Tap an einem Link, im UI sichtbar und konfigurierbar. Technisch ist es zunächst ein `NullSensor` (`observe(pkt) -> []`). Das Interface steht, damit Phase 4 nur die Implementierung ergänzt.

## 7. Angriffs-SDK (Plugin-Contract)

### 7.1 Basisklasse

```python
class AttackMeta(BaseModel):
    name: str
    category: Literal["dos", "evasion", "fuzzing", "recon", "other"]
    description: str
    version: str = "0.1.0"


class Attack[P: BaseModel](ABC):
    meta: ClassVar[AttackMeta]
    params_model: ClassVar[type[BaseModel]]  # automatisch aus P abgeleitet, nicht selbst setzen

    def __init_subclass__(cls, **kwargs: object) -> None:
        super().__init_subclass__(**kwargs)
        # Attack[UdpFloodParams] → params_model = UdpFloodParams (typing.get_args auf __orig_bases__)
        cls.params_model = _resolve_params_model(cls)

    def __init__(self, params: P) -> None:
        self.params = params

    @abstractmethod
    def setup(self, ctx: AttackContext) -> None:
        """Einmalig bei Angriffsstart. Timer hier registrieren."""

    def on_packet(self, ctx: AttackContext, node: str, pkt: ParsedPacket) -> None:
        """Kopie jedes Frames, den ein kontrollierter Knoten empfängt (Antworten, Recon)."""

    def teardown(self, ctx: AttackContext) -> None:
        """Bei Angriffsende. Abschließende Findings melden."""
```

### 7.2 Kontext (einzige Schnittstelle zur Simulation)

```python
class AttackContext(Protocol):
    now: float                          # Sim-Zeit in s, read-only
    rng: random.Random                  # aus Szenario-Seed abgeleitet, pro Angriff isoliert
    controlled_nodes: Sequence[str]     # 1 Knoten (DoS) bzw. N Bots (DDoS)
    view: NetworkView                   # RealisticView (Default) | GodView

    def every(self, interval: float, fn: Callable[[], None], *, until: float | None = None) -> TimerHandle: ...
    def after(self, delay: float, fn: Callable[[], None]) -> TimerHandle: ...

    # Stack-Ebene: ARP/Routing des Knotens werden genutzt
    def send_ip(self, node: str, pkt: IPv4Packet) -> None: ...
    def send_udp(self, node: str, dst: IPv4Address, dport: int, payload: bytes,
                 *, sport: int | None = None, src: IPv4Address | None = None) -> None: ...  # src = Spoofing

    # Roh-Ebene: beliebige Bytes auf ein Interface, umgeht den Stack (Fuzzing, malformte Header)
    def send_raw(self, node: str, iface: str, frame: bytes) -> None: ...
    def bind_udp(self, node: str, port: int) -> None: ...  # Port für on_packet reservieren

    def finding(self, severity: Severity, title: str, detail: str = "") -> None: ...
    def log(self, msg: str, **fields: object) -> None: ...
```

**Zusammenspiel mit dem Host-Stack:** Ein kontrollierter Knoten bleibt ein normaler Host. Sein Stack verarbeitet jeden Frame wie gewohnt (ARP, Echo Reply, ICMP Port Unreachable); `on_packet` bekommt zusätzlich eine geparste Kopie, wie ein Sniffer auf dem eigenen Interface. Will ein Angriff Antworten auf einem UDP-Port selbst behandeln, reserviert er ihn mit `ctx.bind_udp(node, port)`; der Stack sendet dafür dann kein Port Unreachable. Frames, die nicht parsebar sind, erreichen `on_packet` nicht.

**Hilfstypen:**

```python
@dataclass(slots=True, frozen=True)
class ParsedPacket:
    raw: bytes
    eth: Ethernet
    arp: ARP | None = None
    ip: IPv4 | None = None
    l4: ICMP | UDP | None = None          # später TCP
    payload: bytes = b""


class Severity(StrEnum):
    INFO = "info"; LOW = "low"; MEDIUM = "medium"; HIGH = "high"; CRITICAL = "critical"
```

`ParsedPacket` enthält kein Label. `RuleEngine.evaluate` und `IdsSensor.observe` bekommen denselben Typ.

**Informationsmodell:**
- `RealisticView` liefert nur die eigene Konfiguration der kontrollierten Knoten (IP, Gateway, ARP-Cache) und deren empfangenen Traffic. Recon ist Teil des Angriffs.
- `GodView` liefert zusätzlich die komplette Topologie und ACLs. Sie muss im Szenario explizit aktiviert werden (`view: god`) und wird im Report markiert.

### 7.3 Beispiel-Plugin

Als Builtin umgesetzt in `netsim.attacks.udp_flood` (zusätzlich `sport`, `src` und `extra="forbid"`). Im §5-Szenario mit verkürzten Zeiten (1 s Angriff) fällt die Verfügbarkeit von `web` ohne Regel 10 während des Angriffs auf ≈4 % (p95-Latenz 67 ms statt 5 ms); mit Regel 10 bleibt sie bei 100 %.

```python
class UdpFloodParams(BaseModel):
    target: IPv4Address
    dport: int = Field(7, ge=0, le=65535)
    rate_pps: int = Field(5000, gt=0)
    payload_size: int = Field(512, ge=0, le=1472)


class UdpFlood(Attack[UdpFloodParams]):
    meta = AttackMeta(name="udp_flood", category="dos", description="UDP-Flood von allen kontrollierten Knoten")

    def setup(self, ctx: AttackContext) -> None:
        payload = bytes(self.params.payload_size)
        for node in ctx.controlled_nodes:
            ctx.every(1 / self.params.rate_pps,
                      lambda n=node: ctx.send_udp(n, self.params.target, self.params.dport, payload))
```

### 7.4 Festlegungen aus der Umsetzung (#18)

- `params_model` wird in `__init_subclass__` aus `__orig_bases__` der Klasse selbst gelesen; Unterklassen eines konkreten Angriffs erben es, ohne Typargument gilt `NoParams`.
- Zeiten in der SDK-API sind Sekunden (`float`), intern `round(s · 1e9)` ns. `every(..., until=)` ist eine absolute Sim-Zeit (inklusiv). Callbacks dürfen etwas zurückgeben (`Callable[[], object]`). `close()` bricht alle Timer ab und gibt reservierte Ports frei.
- Ein Angriff ist im halboffenen Fenster `[start, start + duration)` aktiv: Der Stopp läuft vor jedem Timer-Tick genau am Ende. Dann werden alle Timer abgebrochen, reservierte Ports freigegeben, Taps entfernt und `teardown` aufgerufen.
- Alles, was über den Kontext gesendet wird, trägt `attack:<id>` (`id` aus dem Szenario, sonst der Plugin-Name; doppelte IDs sind ein Schemafehler). Das gilt auch für Pakete aus `on_packet`; sie bekommen dabei **keine** `cause` auf das empfangene Paket.
- `on_packet` hängt als Tap am Host (`Host.add_tap`) und sieht jeden parsebaren Frame vor den Prüfungen des Stacks. `send_ip` nutzt `Host.send_packet` (fertiger IPv4-Header, Routing des Hosts).
- `finding()` und `log()` erzeugen die Events `finding{attack, severity, title, detail}` bzw. `attack_log{attack, msg, …}` am ersten kontrollierten Knoten. `log`-Felder müssen `str`, `int` oder `bool` sein; `msg` ist positional-only.
- `view: realistic | god` im Szenario; `RealisticView.node()` wirft `PermissionError` für nicht kontrollierte Knoten, `GodView.scenario` liefert das komplette Szenario.
- `AttackRunner(network, plugins)` prüft `params` gegen das `params_model` und meldet Fehler als `ScenarioError` (`attacks.<i>.params.<feld>`); `schedule()` plant Start und Stopp aller Angriffe.

### 7.5 Discovery & Leitplanke

- **Discovery (`sdk.discover_attacks`):** Builtins (`netsim.attacks.BUILTIN_ATTACKS`) → Entry-Point-Gruppe `netsim.attacks` (Name = `meta.name`) → Ordner `plugins/` (jede `*.py` ohne führendes `_`; registriert werden alle nicht-abstrakten `Attack`-Unterklassen mit `meta`). Der erste Name gewinnt. Fehler (Guard, Import, fehlendes `meta`, Namenskonflikt) sammelt `PluginRegistry.errors`, ohne die Suche abzubrechen. Anleitung: `docs/sdk.md`.
- **Hot-Reload:** `netsim run --watch` lädt geänderte Plugins vor dem nächsten Lauf neu. Läufe sind kurz und deterministisch, ein Reload im laufenden Lauf ist daher unnötig.
  - Umsetzung (#21): `netsim.watch` pollt `(mtime_ns, Größe)` der Szenario-Datei und aller `*.py` im Plugin-Ordner (auch `_`-Helfer). Nach einer Änderung wartet es, bis die Dateien ein Intervall lang stabil sind, und startet dann einen neuen Lauf mit frischer Discovery. Kein Extra-Paket, keine Threads.
  - Plugin-Dateien werden aus dem Quelltext kompiliert, nicht über den `.pyc`-Cache: Der prüft nur mtime in ganzen Sekunden und die Größe und würde schnelle Änderungen gleicher Länge übersehen.
  - Fehlgeschlagene Läufe (Szenario-Fehler, Exception im Plugin) beenden `--watch` nicht; ihr Run-Ordner wird gelöscht. Entry-Point-Plugins (installierte Pakete) werden nicht neu geladen. Ctrl+C beendet mit Exit 0.
- **Import-Guard (`sdk.guard`):** Der AST des Plugins wird vor dem Import geprüft. Abgelehnt werden Importe von `asyncio`, `ctypes`, `http`, `httpx`, `multiprocessing`, `requests`, `scapy`, `socket`, `socketserver`, `ssl`, `subprocess`, `urllib` (inkl. Untermodulen), `os.system`/`os.popen`/`os.fork`/`os.exec*`/`os.spawn*` (als Import oder Attribut) sowie `__import__()`/`import_module()` mit verbotenem oder nicht-literalem Namen. Alle Verstöße werden mit Datei und Zeile gemeldet (`GuardError`).
  - Ausdrücklich **keine Security-Grenze**, sondern ein Schutz vor Versehen: Plugins laufen im selben Python-Prozess.
- **Enforcement im eigenen Code** (ab Phase 0):
  - ruff `TID251` (banned-api) verbietet in `src/` und `plugins/` die Module `socket`, `ssl`, `subprocess`, `scapy`, `requests`, `httpx`, `urllib.request`, `http.client`, `ctypes` und `os.system`.
  - `pytest-socket` mit `--disable-socket` in den pytest-Defaults: Jeder Test, der eine Netzwerkverbindung öffnet, schlägt fehl.

## 8. Auswertung

Die Metriken entstehen ausschließlich aus Trace-Events und Ground-Truth-Labels. Frames mit Label `infra` zählen weder als Angriff noch als legitimer Traffic.

| Bereich | Metriken |
|---|---|
| **Angriff** | gesendet; gedroppt durch FW (pro Regel), Link-Queue oder CPU-Queue; zugestellt am Ziel |
| **Legitimer Traffic** | Erfolgsrate und Latenz (p50/p95) **vor / während / nach** dem Angriff ⇒ Verfügbarkeitsverlust |
| **Firewall** | Hits pro Regel, ungenutzte Regeln, **False Positives** (legit geblockt), **False Negatives** (Angriff durchgelassen), Blockquote |
| **Ressourcen** | Peak-Auslastung von Queues und Links, Crash-Events |
| **Findings** | aus Plugins (Severity, Titel, Detail) + automatisch (z. B. `device_crash`) |

**Legitimer Traffic (`traffic`, #17):** Ein `FlowGenerator` sendet Request `k` bei `start + k/rate_pps` und meldet `flow_tx{flow, seq, timeout_ns}` (auch wenn das Senden scheitert) sowie für die erste passende Antwort `flow_rx{flow, seq, rtt_ns}`. `FlowStats` wertet nur diese Events aus: *beantwortet* (RTT ≤ Timeout), *verspätet* (RTT > Timeout), *verloren* (keine Antwort, Timeout abgelaufen), *offen* (Timeout noch nicht abgelaufen). Verfügbarkeit = beantwortet / (gesendet − offen); Latenz p50/p95 per Nearest-Rank in ganzen ns. Zeitfenster (`start_ns`, `end_ns`) liefern vor/während/nach.

**Festlegungen `analysis` (#20):**
- `Metrics(scenario)` ist ein Bus-Subscriber (`sim.bus.subscribe(metrics.observe)`). Er nutzt intern `FlowStats` und hält nur Zähler, keine Events oder Frames. `metrics.report(now_ns)` liefert einen `Report` (pydantic).
- Der `Report` enthält nur ganze Zahlen (Zähler, ns) und keine Floats. `Report.to_json()` ist deshalb bei gleichem Seed byte-identisch. Verhältnisse wie Verfügbarkeit und Blockquote berechnet erst der Renderer.
- Fenster: *während* = [frühester Angriffsstart, spätestes Angriffsende), das Ende wird auf die Szenario-Dauer gekürzt. *Vor* und *nach* liegen davor bzw. danach. Ohne Angriffe gibt es nur ein Fenster `total`. *Nach* enthält das Abarbeiten der Queues, die Verfügbarkeit erholt sich also erst verzögert.
- Firewall: Hits pro `(node, binding, rule_id, action)`, getrennt nach attack/legit/infra. Die Default-Action ist eine eigene Zeile ohne `rule_id`. Ungenutzte Regeln sind die Regeln der Szenario-ACL ohne Hit.
  - Gezählt wird **pro ACL-Entscheidung**: FP = legit + `deny`, FN = attack + `permit`, Blockquote = `attack_denied / attack_decisions`.
  - Auch Pakete, die ein Angriff nur auslöst (z. B. ICMP Port Unreachable des Angreifers auf Echo-Antworten), tragen dessen Label und zählen mit.
- Angriffe:
  - *gesendet* = IPv4-`frame_tx` plus `drop`, jeweils ohne `cause` an einem kontrollierten Knoten. Der `drop` erfasst Pakete, die den Angreifer nie verlassen (z. B. `arp_queue_full`). ARP-Frames zählen nicht.
  - *zugestellt* = `service_rx` mit dem Label des Angriffs.
  - Drops pro Knoten und Grund.
  - Die Sicht des Angriffs (`view`) steht pro Angriff im Report, `god_view` markiert den ganzen Report.
- `render_markdown(report)` erzeugt den Markdown-Report (GitHub-Tabellen). Er berechnet Verfügbarkeit und Blockquote mit Ganzzahlarithmetik (eine Nachkommastelle, kaufmännisch gerundet) und zeigt RTTs in ms mit µs-Auflösung. Leere Abschnitte erscheinen als „_None._“, fehlende Werte als `-`. `|` und Zeilenumbrüche in Texten aus Plugins werden maskiert.
- Nicht enthalten: Peak-Auslastung von Queues und Links (braucht Queue-Events), `device_crash` und automatische Findings (Phase 3).

Ausgabe: `runs/<timestamp>/report.json` + `report.md` (P1), `report.html` (P2a), `trace.jsonl` (optional, für Replay/PCAP).

**Festlegungen CLI `run` (#21):**
- `netsim run SZENARIO [--out runs] [--trace] [--plugins plugins]` schreibt nach `<out>/<YYYYmmdd-HHMMSS>/`; existiert der Ordner schon, wird `-1`, `-2`, … angehängt. Die Uhrzeit benennt nur den Ordner, die Simulation sieht sie nie.
- `--trace` schreibt `trace.jsonl` (Header + ein Event pro Zeile). Der Trace-Hash wird immer berechnet und ausgegeben; er entspricht dem SHA-256 der Datei ohne Header.
- Discovery-Fehler sind bei `run` nur Warnungen. Abgebrochen wird erst, wenn das Szenario ein fehlendes Plugin braucht (`ScenarioError`, Exit 1, der Run-Ordner wird wieder gelöscht). `netsim attacks list` endet bei Discovery-Fehlern mit Exit 1.
- Exit-Code 0 heißt „Lauf ok“, unabhängig davon, wie gut die Firewall abschneidet.
- `--watch` siehe §7.5 (Hot-Reload).
- `netsim trace SZENARIO AKTION [--plugins plugins]` (#60) simuliert das Szenario und gibt den Pfad der Aktion aus (Zeit, Knoten, Event, Trace-ID, Ursache, Details mit Frame-Zusammenfassung); schreibt keinen Run-Ordner. Eine unbekannte Aktion ist Exit 1.

**PCAP:** Da Frames echte Ethernet-Bytes mit Sim-Zeitstempel sind, ist ein PCAP-Writer (Linktype 1) ein reiner Trace-Subscriber mit ca. 50 Zeilen. Es ist keine Vorab-Architektur nötig, deshalb erst in Phase 3.

## 9. Phasenplan

Reihenfolge: 0 → 1 → **2b → 2c → 2a** → 3 → 4 (ADR 0002, ADR 0003). Die Bezeichnungen bleiben, damit Verweise gültig sind.

| Phase | Inhalt | Abnahme |
|---|---|---|
| **0 – Setup** | Repo, Tooling, CI, CLAUDE.md, Skelett | CI grün auf leerem Paket |
| **1 – MVP** | core, packets (Eth/ARP/IPv4/ICMP/UDP), net, Host/Switch/Router/Firewall, stateless ACL, Loader, Traffic-Generator, CPU-Modell, SDK v0 + Guard, `udp_flood`, Report JSON/MD, CLI | Szenario §5 läuft end-to-end; Regel 10 stellt Verfügbarkeit her; Trace-Hash deterministisch (**erledigt**, #22) |
| **2b – Interaktiver Designer** | Engine: Layout `pos`, Knotentypen `pc`/`server`/`hub`, Tabellen-Events, Nutzeraktion Ping, `replay`. FastAPI + Web-UI: Topologie-Editor (Geräte-Palette, Drag'n'Drop, Kabel zwischen Ports, Eigenschaften-Panel, Speichern als YAML), Schritt-Modus mit animiertem Paketweg und Geräte-Tabellen | Topologie mit PCs, Hub, Switch, Router und Server im Editor bauen, Ping senden, Schritt für Schritt inkl. ARP nachvollziehen, ARP-/MAC-Tabellen je Schritt ansehen |
| **2c – Netzwerk-Grundlagen** | Kandidaten: DHCP, DNS, Paket-Inspektor pro Schicht, Ereignisliste | Umfang nach 2b |
| **2a – TCP & DDoS** | TCP + SYN-Backlog, `syn_flood`, `ddos` (100 Bots), HTML-Report, Angriffe im Editor, IDS-Platzhalter (visuell), Peak-Auslastung von Queues/Links (#54) | DDoS mit 100 Bots < 30 s Laufzeit |
| **3 – Red-Team-Tiefe** | Stateful Firewall (Conntrack), `fw_probe` (Regel-Lücken systematisch testen) + statische ACL-Analyse (Shadowed/Redundant Rules), `fuzzer` (Mutationsstrategien über `send_raw`), IPv4-Fragmentierung/Reassembly, PCAP-Export | Fuzzer findet absichtlich eingebauten Parser-Bug in Demo-Service |
| **4 – Blue-Team** | IDS (Schwellen + Signaturen), NAT, VLAN, ARP-Spoofing, MAC-Flooding, IPv6 | Report enthält „erkannt“-Spalte |

## 10. Projekt-Setup

### 10.1 Verzeichnisstruktur

```
netsim/
├── pyproject.toml            # uv, ruff, mypy, pytest, Entry-Points
├── README.md  LICENSE  CLAUDE.md
├── .gitignore  .pre-commit-config.yaml
├── .github/workflows/ci.yml
├── docs/
│   ├── ARCHITECTURE.md
│   ├── sdk.md                # Angriffe schreiben (Tutorial + API-Referenz)
│   └── adr/                  # Architecture Decision Records, 1 Datei pro Entscheidung
├── src/netsim/
│   ├── core/  packets/  net/  devices/  stack/  services/  replay/
│   ├── firewall/  traffic/  topology/  sdk/  attacks/  analysis/
│   ├── api/                  # Phase 2b
│   └── cli.py
├── plugins/                  # eigene Angriffe/Engines
├── scenarios/                # Szenario-YAMLs
├── web/                      # Phase 2b (Svelte)
└── tests/
    ├── unit/                 # Parser, ACL-Semantik, Routing-LPM, Queues
    ├── property/             # hypothesis: Roundtrips, „Bytes → nur ParseError“
    └── integration/          # Szenarien end-to-end, Determinismus (Trace-Hash)
```

### 10.2 Tooling

| Zweck | Tool |
|---|---|
| Paket-/Env-Management | **uv** |
| Lint + Format | **ruff** (`ruff check`, `ruff format`, banned-api `TID251`) |
| Typen | **mypy --strict** |
| Tests | **pytest**, pytest-cov, **hypothesis**, pytest-socket |
| Config/Validierung | pydantic v2, PyYAML |
| CLI | Typer + Rich |
| Hooks | pre-commit (ruff, mypy, Trailing Whitespace, Large-File-Check) |
| CI | GitHub Actions, alle Jobs parallel: `lint`, `typecheck`, `test` (ohne `slow`, mit Coverage-Report) und `test-slow` (volle Szenario-Läufe, ohne Coverage) auf Python 3.12 + 3.13 |

**Performance-Budget:**
- Kein pydantic im Hot Path: Header, `ParsedPacket`, `Envelope` und `TraceEvent` sind `@dataclass(slots=True)`. pydantic nur beim Laden von Szenario und Parametern.
- JSONL-Trace nur mit `--trace`; Metriken und Trace-Hash laufen als Subscriber im Speicher.
- Ab Phase 1 misst ein Benchmark (`tests/perf`, Marker `slow`) Events pro Sekunde im MVP-Szenario. Er setzt nur eine lockere Untergrenze (10.000 Events/s); lokal sind es etwa 80.000 (≈500.000 Events in 6 s). Zielgröße für Phase 2a: DDoS-Szenario mit 100 Bots < 30 s auf einem GitHub-Actions-Runner.

**Teststrategie für die Engine:**
- **Property-Tests:** `unpack(pack(h)) == h` für alle Header; beliebige Bytes führen **nur** zu `ParseError`. Das ist interner Fuzzing-Schutz für die Parser.
- **Determinismus:** Szenario 2× mit gleichem Seed ⇒ identischer Trace-Hash (`TraceHasher`, kanonisches JSON, §2), gleich auf Python 3.12 und 3.13.
- **Tabellengetriebene ACL-Tests:** First-Match, Ranges, Implicit Deny.
- **Golden-Tests:** Ping über Router (ARP-Auflösung, TTL, ICMP-Reply); MAC-Learning.

### 10.3 .gitignore (Kern)

```
__pycache__/  *.py[cod]  .venv/  dist/  build/  *.egg-info/
.mypy_cache/  .ruff_cache/  .pytest_cache/  .coverage  htmlcov/
runs/  *.pcap  *.pcapng
web/node_modules/  web/dist/
.env  .env.*  .claude/settings.local.json
.DS_Store  .idea/  .vscode/
```

### 10.4 README-Gerüst

1. Titel + Einzeiler + Badges (CI, Coverage, Lizenz)
2. **Scope & Leitplanke:** ausschließlich simuliertes Netz, keine reale I/O
3. Features (Simulation, SDK, Builtin-Angriffe, Reports) + Screenshot/GIF (ab P2b)
4. Quickstart (`uv sync`, `uv run netsim run scenarios/mvp_dos.yaml`)
5. Beispiel-Report (Auszug)
6. Eigenen Angriff schreiben → `docs/sdk.md`
7. Architektur → `docs/ARCHITECTURE.md`
8. Roadmap (Phasen) · Contributing · Lizenz

### 10.5 Branch-/Commit-Strategie

- **GitHub Flow:** `main` ist geschützt (PR + grüne CI Pflicht, kein Force-Push); Feature-Branches `feat/<issue>-<slug>`, `fix/…`, `docs/…`. Claude-Cloud-Sessions arbeiten auf ihren vorgegebenen `claude/…`-Branches; das Schema gilt dann für PR-Titel und Commits.
- **Conventional Commits** (`feat(packets): add IPv4 header parsing`), Squash-Merge pro PR.
- **1 Issue = 1 Branch = 1 PR**, Ziel ≤ ~400 geänderte Zeilen.
- Releases als Tags pro Phase (`v0.1.0` = MVP).
