# Wimb0x

A clean-room, **zero-dependency** Kotlin library for talking to MikroTik routers
over the **native WinBox protocol** (TCP 8291) — the same binary protocol the
official WinBox and TikApp clients speak.

Not the RouterOS API (8728), not REST, not SSH.

## Why WinBox protocol?

- **Zero router setup** — port 8291 is on by default; API-based tools first
  require enabling the `api` service on the router. Wimb0x just connects.
- **Encrypted by default** — EC-SRP5 login with AES session encryption,
  no certificates to install.
- **Push updates** — subscribe once and the router pushes changes as they
  happen. No polling.
- **Full client parity** — if WinBox can show it, this protocol can read it
  (including things like SFP DDM optics data).

## Features

- Login: EC-SRP5 (RouterOS ≥ 6.43) with automatic fallback to legacy MD5 —
  the mode is picked at runtime; one session API for v6 and v7.
- Binary M2 TLV codec — byte-exact encoder/decoder.
- Typed CRUD for the tables that matter: PPP secrets / profiles / active,
  hotspot **users, user profiles, servers, bindings, active**, IP addresses,
  firewall, queues, routes, DNS, interfaces, bridge, DHCP, logs, neighbors.
- **SFP DDM** read natively (temperature, voltage, Tx/Rx optical power).
- **Live tables via SUBSCRIBE** — mirror tables that update themselves.
- **Hotspot voucher expiry** (`HotspotExpiry`) — Mikhmon-style auto-remove:
  on-login scripts stamp an expiry marker at first login; a scheduled
  remover script deletes users whose validity or limits are exhausted.
  Research + live results: `docs/HOTSPOT-EXPIRY-RESEARCH-2026-10-20.md`.
- Tools: ping (start → poll → stop), terminal for arbitrary commands.
- MNDP discovery (UDP 5678) — find routers on the LAN, resolve MAC → IP.

Every handler and field mapping in this repo was proven against real
hardware — RouterOS 6.49 (RB750Gr3) and 7.24 (RB4011) — not guessed
from documentation.

## Quick start

```kotlin
import tik.foundation.winbox.*

fun main() {
    WinboxSession("192.168.88.1", 8291).use { s ->
        s.connect()
        s.login("admin", "password")
        println("mode: ${s.sessionMode}") // EC-SRP5/AES or legacy/MD5

        // Generic read of any table
        val secrets = s.getAllRows(WinboxPaths.PPP_SECRET)
        println("${secrets.size} PPP secrets")

        // Typed helpers
        s.getLogs().take(5).forEach { println("[${it.buffer}] ${it.message}") }
        val sfp = s.getSfpInfo("sfp-sfpplus1")
        println("SFP: ${sfp?.temperatureC} °C, Rx ${sfp?.rxPowerDbm} dBm")

        // Write: add a hotspot voucher user on a profile
        s.addHsUser(HsUserInput(
            name = "vcr-8f3k", password = "x7q2",
            profileId = 3, limitUptimeSec = 3 * 3600,
        ))
        // Note: set/remove target the 0xFE0001 item id from getAllRows —
        // targeting by name silently does nothing (a real protocol gotcha).
    }
}
```

## Live updates (subscribe, no polling)

```kotlin
val main = WinboxSession(host, port).apply { connect(); login(user, pass) }
WinboxSubscriber(host, port).use { sub ->
    sub.connect(); sub.login(user, pass)
    val table = sub.liveTable(
        session = main,
        path = WinboxPaths.PPP_SECRET,
        parse = { row -> row.str(m2Key(1, M2Ns.USER)) },
        onChange = { snap -> println("${snap.size} secrets") },
    )
    Thread.sleep(30_000)
}
```

The router ACKs the subscription, then pushes changed rows as they happen;
deletes arrive as marker rows. Details: `docs/ARCHITECTURE.md`.

## How it works

```
TCP 8291 → handshake (EC-SRP5 or legacy MD5) → M2 binary TLV messages
```

- Handshake: EC-SRP5 is attempted first; if the router stays silent ≥ 3 s
  it is legacy-only — reconnect and run the MD5 challenge-response flow.
- Session crypto: AES-128-CBC per frame, per-direction keys via HKDF from
  the SRP shared secret. Curve25519 (Weierstrass form) lives in `EcSrp5.kt`.
- M2 messages: `M2` magic + 3-byte key + typed value; handler paths are
  `u32[]`, e.g. `[27,101]` = `/ppp secret`. Byte-level spec in
  `docs/PROTOCOL.md`, handlers in `docs/HANDLERS.md`, field mappings in
  `docs/FIELD-MAP-2026-10-15.md`.

## Build & test

```bash
./gradlew build
./gradlew test     # offline unit tests (codec, crypto vectors, parsers)
```

Requires JDK 17+. The library itself has no dependencies.
Live tests run against real routers; see `examples/`.

## Layout

```
src/main/kotlin/tik/foundation/
├── winbox/       # session, M2 codec, crypto, CRUD, fields, features,
│                 # subscriber, SFP, hotspot expiry scripts
└── discovery/    # MNDP discovery + MAC → IP resolution
docs/             # protocol spec, handler table, field maps, research notes
examples/         # live test & dump tools (run against your own router)
```

## Caveats

- MNDP discovery needs LAN broadcast; it cannot cross NAT/proxies.
- A few exotic writes are still unmapped (documented per-table in the code);
  unmapped fields are always marked as such, never guessed.

## Disclaimer

Unofficial community project. Not affiliated with or endorsed by MikroTik.
"RouterOS", "WinBox", and "MikroTik" are trademarks of MikroTikls SIA.
Use against routers you own or are authorized to manage.

## License

MIT — see [LICENSE](LICENSE).
