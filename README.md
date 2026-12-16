# Automated Serial File Transfer (asft)

A modern-style replacement for XMODEM/UUCP-style workflows: secure, unattended, bidirectional file transfer over constrained serial links where TCP/IP is not practical.

## Overview

`asft` exchanges files between a Linux **gateway** and one or more Linux **nodes** over a serial connection (for example RS-485, RS-232/UART, some modems or radio serial links). The network is a **star**: a single gateway initiates all communication, and nodes respond only to gateway requests.

Key points (high level):

- **Serial assumptions:** 8N1, half-duplex by default in typical setups (full-duplex may be supported depending on hardware), default on-the-wire frame size is **111 bytes** (108-byte payload region + 3 bytes framing).
- **Unattended operation:** designed for automatic transfers; file transfer can resume across connectivity loss while the processes keep running.
- **Multipoint:** one gateway can talk to multiple nodes if the medium allows.
- **Experimental:** the wire format is **not stable**. Gateway and all nodes must run the **same version** of `asft`.

For security and protocol/design background, see [DESIGN.md](DESIGN.md).

## Build

Requirements: OpenSSL 3.x development headers.

```sh
make
```

Clean build artifacts with `make clean`. You can override `CC`, `CFLAGS`, `LDFLAGS`, and `LDLIBS` on the make command line if needed.

## Quick start

Full step-by-step instructions (keys, config files, verification, directories, running, safe file sending) are in [USAGE.md](USAGE.md).

At a glance:

1. Generate keys with `./asft -g` (one `network_id` for the network, plus one link key per gateway–node link).
2. Create `gateway.conf` / node configs from the provided `*.conf.example` files and set keys/ports.
3. Verify each link with `./asft -c <config>` and confirm matching fingerprints on both ends.
4. Create `to_<label>` / `from_<label>` directories in the working directory, then run `./asft <config>` on each host.

## Documentation

- [USAGE.md](USAGE.md) — build details, CLI, keys, configuration, verification, directories, running, sending files, options reference, operational notes
- [DESIGN.md](DESIGN.md) — overview, protocol/data flow (high level), security model, limits and non-goals, design notes
- [PLAN.md](PLAN.md) — roadmap / development notes (separate)
- Examples: `gateway.conf.example`, `node01.conf.example`, `node02.conf.example`, `node03.conf.example`
- License: [LICENSE](LICENSE)

## License

Released under the ISC License. See [LICENSE](LICENSE).