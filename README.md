# asft — Automated Serial File Transfer

`asft` moves files between Linux machines over a serial connection. It is meant
for links where TCP/IP is unavailable or impractical, such as RS-485, RS-232,
USB-to-serial adapters, modems, or radio serial links. It can also use a
pseudo-terminal device, for example to talk to a software modem.

The network is a star: one **gateway** talks to one or more **nodes**. The
gateway starts every exchange and the nodes reply. Files are transferred in
both directions, and transfers resume if the link drops while both processes
keep running.

`asft` is experimental. The wire format changes between versions, so run the
same `asft` binary on the gateway and all nodes.

## Requirements

- Linux
- OpenSSL 3.x development files
- A serial device accessible by the user running `asft`

## Build

```sh
make
```

`make clean` removes build artifacts.

## Quick start

1. Generate keys with `./asft -g`: one `network_id` for the whole network, and
   one link key for each gateway–node pair.
2. Copy `gateway.conf.example` and `node01.conf.example` to files without the
   `.example` suffix, then fill in the keys and serial ports. Add more `node`
   lines on the gateway for additional nodes.
3. Check each link with `./asft -c <config>` on both ends and confirm the
   fingerprints match.
4. Create the `to_<label>` and `from_<label>` directories in the working
   directory on each machine.
5. Run `./asft <config>` on the gateway and on every node.

See [USAGE.md](USAGE.md) for the full setup guide and configuration reference.
See [DESIGN.md](DESIGN.md) for how it works and the security model.
`PLAN.md` contains development notes.

## License

ISC License. See [LICENSE](LICENSE).
