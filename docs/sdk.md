# Angriffs-SDK – eigene Angriffe schreiben

Ein Angriff ist eine Python-Klasse, die von `netsim.sdk.Attack` erbt. Er läuft ausschließlich in der geschlossenen Simulation: Er steuert simulierte Hosts und sendet simulierte Pakete. Echte Netzwerk-I/O ist im ganzen Projekt verboten (siehe „Regeln“).

Vertrag und Hintergründe: [ARCHITECTURE §7](ARCHITECTURE.md#7-angriffs-sdk-plugin-contract).

## Minimalbeispiel

`plugins/probe.py`:

```python
from ipaddress import IPv4Address

from pydantic import BaseModel, Field

from netsim.sdk import Attack, AttackContext, AttackMeta, Severity
from netsim.packets import UDP, ParsedPacket


class ProbeParams(BaseModel):
    target: IPv4Address
    ports: list[int] = Field(default=[7, 9, 53], min_length=1)


class Probe(Attack[ProbeParams]):
    """Schickt je ein UDP-Datagramm an mehrere Ports und meldet, welche antworten."""

    meta = AttackMeta(name="udp_probe", category="recon", description="UDP-Ports abfragen")

    def setup(self, ctx: AttackContext) -> None:
        self.node = ctx.controlled_nodes[0]
        self.open: set[int] = set()
        ctx.bind_udp(self.node, 40000)  # Antworten selbst auswerten, kein Port Unreachable
        for i, port in enumerate(self.params.ports):
            ctx.after(0.01 * i, lambda port=port: ctx.send_udp(self.node, self.params.target, port, b"?", sport=40000))

    def on_packet(self, ctx: AttackContext, node: str, pkt: ParsedPacket) -> None:
        if isinstance(pkt.l4, UDP) and pkt.l4.dport == 40000:
            self.open.add(pkt.l4.sport)

    def teardown(self, ctx: AttackContext) -> None:
        for port in sorted(self.open):
            ctx.finding(Severity.LOW, f"UDP-Port {port} antwortet", str(self.params.target))
```

Im Szenario:

```yaml
attacks:
  - plugin: udp_probe        # = meta.name
    controls: [attacker]     # Hosts, die der Angriff steuert
    start: 2s
    duration: 1s
    params: {target: 10.0.2.10, ports: [7, 9]}
```

## Eingebaute Angriffe

| Name | Kategorie | Parameter |
|---|---|---|
| `udp_flood` | `dos` | `target`, `dport` (7), `rate_pps` (5000, **pro kontrolliertem Knoten**), `payload_size` (512, 0–1472), optional `sport` (sonst neuer Ephemeral-Port je Datagramm) und `src` (gefälschte Absenderadresse). Meldet am Ende ein `finding` mit der Zahl der gesendeten Datagramme. Quelltext: `src/netsim/attacks/udp_flood.py`. |

## Bausteine

| Element | Bedeutung |
|---|---|
| `Attack[P]` | `P` ist ein pydantic-Modell für die `params` aus dem Szenario. `params_model` wird daraus automatisch abgeleitet; ohne Typargument gilt `NoParams`. |
| `meta = AttackMeta(...)` | Pflicht. `name` ist der Name im Szenario, `category` eine von `dos`, `evasion`, `fuzzing`, `recon`, `other`. |
| `setup(ctx)` | Einmal beim Start. Timer hier registrieren. |
| `on_packet(ctx, node, pkt)` | Optional. Kopie jedes parsebaren Frames, den ein kontrollierter Knoten empfängt (wie ein Sniffer). |
| `teardown(ctx)` | Optional. Beim Ende, für abschließende Findings. |

**Kontext (`ctx`)** – die einzige Verbindung zur Simulation. Zeiten sind Sekunden.

| Methode | Zweck |
|---|---|
| `ctx.now` | Sim-Zeit in s |
| `ctx.every(interval, fn, until=None)`, `ctx.after(delay, fn)` | Timer; der erste `every`-Aufruf kommt nach einem Intervall. `until` ist eine absolute Zeit. |
| `ctx.send_udp(node, dst, dport, payload, sport=None, src=None)` | Über den Stack des Knotens (Routing, ARP); `src` fälscht die Absenderadresse. |
| `ctx.send_ip(node, IPv4(...))` | Fertiger IPv4-Header (eigene TTL, Flags, Checksumme) über das Routing des Knotens. |
| `ctx.send_raw(node, iface, frame)` | Beliebige Bytes direkt aufs Interface, am Stack vorbei (Fuzzing). |
| `ctx.bind_udp(node, port)` | Port reservieren: Der Stack sendet kein Port Unreachable, Antworten kommen über `on_packet`. |
| `ctx.rng` | Zufall, pro Angriff aus dem Szenario-Seed abgeleitet. |
| `ctx.finding(severity, title, detail)` | Ergebnis für den Report (`finding`-Event). |
| `ctx.log(msg, **fields)` | Notiz im Trace (`attack_log`-Event); Werte nur `str`, `int`, `bool`. |
| `ctx.view` | Was der Angriff wissen darf (siehe unten). |

**Wissen:** `ctx.view` ist standardmäßig eine `RealisticView`: nur die eigene Konfiguration der kontrollierten Knoten (`view.node(name)`: Interfaces, IPs, Gateway) und deren ARP-Cache (`view.arp_lookup`, nur lesend: liefert für abgelaufene Einträge `None` und verändert nichts). Ziele, ACLs und Topologie muss der Angriff selbst herausfinden. Mit `view: god` im Szenario gibt es eine `GodView` mit `view.scenario`; der Report markiert das.

## Ablauf und Labels

- Ein Angriff ist im Fenster `[start, start + duration)` aktiv. Am Ende bricht der Runner alle Timer ab, gibt Ports frei und ruft `teardown` auf. Ein Timer, der genau am Ende fällig wäre, läuft nicht mehr.
- Alles, was der Angriff sendet, trägt das Ground-Truth-Label `attack:<id>` (`id` aus dem Szenario, sonst der Plugin-Name). Geräte sehen dieses Label nie; die Auswertung nutzt es für Treffer- und Fehlerquoten.

## Plugins finden lassen

1. **Ordner `plugins/`:** jede `*.py`-Datei ist ein Plugin-Modul; Dateien mit `_` am Anfang sind Hilfsmodule und werden nicht durchsucht. Jede nicht-abstrakte `Attack`-Unterklasse darin wird registriert.
2. **Entry-Points:** ein installiertes Paket meldet Angriffe in der Gruppe `netsim.attacks` an; der Name des Entry-Points muss `meta.name` entsprechen:
   ```toml
   [project.entry-points."netsim.attacks"]
   udp_probe = "my_attacks.probe:Probe"
   ```
3. **Builtins** (z. B. `udp_flood`) haben Vorrang. Bei gleichem Namen gewinnt der zuerst gefundene; der Konflikt wird gemeldet.

Kaputte Plugins halten die Suche nicht auf: Fehler landen in `PluginRegistry.errors`. `params` werden beim Laden des Szenarios gegen das `params_model` geprüft (`attacks.<i>.params.<feld>: …`).

**Ausprobieren:** `netsim attacks list` zeigt, was gefunden wurde, samt Fehlern. Beim Entwickeln startet `netsim run <szenario> --watch` nach jeder gespeicherten Änderung an Szenario oder `plugins/*.py` einen neuen Lauf; eine Exception im Plugin wird angezeigt, ohne das Beobachten zu beenden. Installierte Entry-Point-Plugins werden dabei nicht neu geladen.

## Eigene Firewall-Engines

Neben Angriffen lassen sich auch Firewall-Entscheider austauschen (z. B. Rate-Limit, Geo-Blocklist). Eine Engine ist jede Klasse mit `evaluate(pkt, iface, direction) -> Verdict`; erzeugt wird sie von einer Factory, die eine `EngineConfig` bekommt (`acl`, `default_action` und die `engine_params` aus dem Szenario):

```python
from pydantic import BaseModel

from netsim.firewall import UNFILTERED, Action, Direction, EngineConfig, Verdict
from netsim.packets import ParsedPacket


class RateLimitParams(BaseModel):
    max_per_source: int


class RateLimit:
    def __init__(self, config: EngineConfig) -> None:  # die Klasse ist ihre eigene Factory
        self.limit = RateLimitParams.model_validate(config.params).max_per_source
        self.seen: dict[str, int] = {}

    def evaluate(self, pkt: ParsedPacket, iface: str, direction: Direction) -> Verdict:
        if pkt.ip is None or direction is not Direction.IN:
            return UNFILTERED
        count = self.seen[str(pkt.ip.src)] = self.seen.get(str(pkt.ip.src), 0) + 1
        return Verdict(Action.DENY, "rate_limit") if count > self.limit else Verdict(Action.PERMIT, "rate_limit")
```

Registrierung über die Entry-Point-Gruppe `netsim.firewall_engines` (der Name ist der Wert für `engine:`):

```toml
[project.entry-points."netsim.firewall_engines"]
rate_limit = "my_engines.rate:RateLimit"
```

```yaml
fw1:
  type: firewall
  ifaces: {outside: 10.0.1.1/24, inside: 10.0.2.1/24}
  engine: rate_limit
  engine_params: {max_per_source: 100}
```

Auch Engine-Module laufen durch den Import-Guard. `UNFILTERED` heißt „keine Regel zuständig“ (kein `acl_hit`-Event); jede andere Entscheidung erscheint als `acl_hit` mit der `rule_id` aus dem `Verdict`.

## Regeln

- **Keine echte Netzwerk-I/O, keine Prozesse, kein nativer Code.** Der Import-Guard prüft jedes Plugin vor dem Import und lehnt z. B. `socket`, `ssl`, `http`, `urllib`, `requests`, `scapy`, `subprocess`, `asyncio`, `ctypes` und `os.system` ab. Er ist ein Schutz vor Versehen, keine Sicherheitsgrenze.
- **Determinismus:** Zufall nur über `ctx.rng`, Zeit nur über `ctx.now`; kein `random` auf Modulebene, kein `time.time()`. Gleicher Seed ⇒ gleicher Trace.
- **Kein Zugriff an `ctx` vorbei** auf Geräte oder den Simulator: Nur so bleiben Labels und Informationsmodell korrekt.
