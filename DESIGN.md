# How asft works

`asft` transfers files between one gateway and one or more nodes over a serial
link. It is built for slow, half-duplex, or lossy links where TCP/IP is not an
option: RS-485, RS-232/UART, modems, and radio serial connections. The design
favors simple request/response exchanges that continue to work when
connectivity comes and goes.

## Network layout

Every network has one gateway and one or more nodes. The gateway polls the
nodes in round-robin order and initiates every exchange. Nodes only reply;
they never transmit on their own.

Each side has a directory for every peer. The gateway has `to_node01` and
`from_node01` for node01, and node01 has `to_gw` and `from_gw` for the
gateway. Dropping a file into a `to_` directory queues it for the other side.

## Disruption handling

While both processes are running, transfer state is kept in memory. If the
link drops partway through a transfer, the transfer resumes when the link
comes back. Restarting either process discards that in-memory state.

On the gateway, unanswered requests are retried. A node that stays silent or
has no data backs off exponentially, from 1 second up to `backoff_time_max`.
Normal progress resets the backoff. Error responses can push the backoff to
half of `backoff_time_max` to reduce traffic on a failing link.

The timeout settings separate the wait for normal packets, pings, and
key-exchange packets, since small control packets can succeed on links where
larger transfers need more time. See [USAGE.md](USAGE.md) for the option
names.

## Security

The goal is to encrypt and authenticate everything sent over the serial link
and to authenticate each peer, even if someone can read or inject traffic on
the wire.

### Keys

- `network_id` is a shared value used as a salt when deriving keys. It is
  identical across the network and is not itself a secret.
- Link keys are shared by one gateway–node pair, with a different key for
  each node. Holding the right link key and `network_id` identifies a peer.

Generated keys should never be reused. The example keys in the documentation
are rejected by `asft`.

Use `./asft -c <config>` on both ends to compare a fingerprint of the
configuration. Matching fingerprints confirm that both sides have the same
link key and `network_id`.

### Protection

- Every packet is encrypted and authenticated using session keys derived
  through the protocol.
- Files have an additional end-to-end authentication check, so a received
  file cannot be passed off as having come from the other direction.
- Replayed packets are detected without requiring synchronized clocks.
- Session keys are ephemeral and are rotated periodically, so compromise of
  one session key does not expose other sessions.

Anyone who has a peer's config file can impersonate that peer, so restrict
access to config files.

### Limits

- `asft` is experimental and its wire format is not stable. All peers must
  run the same version.
- Traffic observers can still see timing, message patterns, and approximate
  file sizes. `asft` does not hide this metadata.
- `asft` is not designed to provide anonymity.

## Wire format

The serial link is expected to use 8N1 framing. Half-duplex operation is the
typical setup, though full-duplex hardware and links can work. A
pseudo-terminal device can be used instead of real serial hardware, for example
with a software modem; the configured baud rate is ignored for pseudo-terminals.

Packets are identified by their length. There are four packet types before
COBS framing:

| Packet type | Size | Purpose |
| --- | ---: | --- |
| Ping/pong | 10 bytes | Establish fresh nonces at session start |
| Key exchange | 68 bytes | Carry the ephemeral encrypted X448 public key |
| Short data frame | 8 bytes | Carry only the authenticated header, with no payload |
| Data packet | 108 bytes | Carry the authenticated header plus up to 100 bytes of file data |

The short 8-byte frame is used when there is no file data to send. It still
carries the encrypted and authenticated flags (ACK, sequence, reset, and
error), so acknowledgements and control replies do not require a full-size
packet. Data packets use the same 8-byte header followed by a 100-byte payload.

Each session begins with a ping/pong exchange to establish fresh nonces. The
peers then perform an ephemeral X448 key exchange bound to those nonces, and
derive directional session keys with HKDF from the link key and `network_id`.
Data packets are protected under the resulting session key. Sessions are
rotated before the packet counter can be reused.

## File transfer rules

A file is queued when a normal file appears in a `to_<label>` directory.
Dotfiles are ignored when sending and rejected when received. Names with `/`,
`\`, or control characters are skipped. Only readable regular files are sent;
symlinks are ignored. Queued files are sent oldest `ctime` first, and the
default maximum file size is 1,000,000 bytes.

See [USAGE.md](USAGE.md) for setup and day-to-day operation. Development notes
are in [PLAN.md](PLAN.md).
