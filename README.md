# Automated Serial File Transfer tool

A modern replacement for XMODEM and UUCP.

Exchange files where TCP/IP just can't.

## Introduction

> **Experimental software.** The wire format is not stable: any change may be
> incompatible with earlier versions. The gateway and every node must always
> run exactly the same version of `asft`.

This software enables secure, unattended, multipoint, bidirectional file transfer over a severely constrained channel.
Two or more Linux hosts exchange files automatically over a serial port.
A wide range of transmission speeds and line types is supported.

Minimum line requirements are:

* 8 bits (8N1)
* Half-duplex (full-duplex is also supported)
* Default frame size is 111 bytes (108-byte long packet plus 3 bytes of framing)

Examples:

* RS-485
* RS-232
* UART
* SHDSL modem
* LoRa serial modem
* other wireless and wired modems

The star-shaped network consists of a single gateway and one or more nodes.
The communication is always initiated by the gateway.
Nodes only respond to requests coming from the gateway.

Default file size limit is 1000000 bytes.
Files whose names begin with a dot are never sent and are rejected on receipt. Names containing `/`, `\` or control characters are also skipped.
Only readable regular files are sent. Symlinks are ignored.

## Build

```
make
```

`make clean` removes the binary and object files.
`CC`, `CFLAGS`, `LDFLAGS` and `LDLIBS` can be overridden on the command line.
OpenSSL 3.x development headers are required.

## Command-line options

```
asft <config_file>       Run the gateway or node using this configuration
asft -c <config_file>    Check the configuration and print link fingerprints
asft -g                  Generate a new random key and exit
```

`-c` derives the keys without opening the serial port or transferring files.
It prints one line per configured link: a short fingerprint and the peer label.

```
1a62bab27150946f node01
```

`-g` prints a random 256-bit key encoded in base64.

## Run

### 1. Generate keys

Two kinds of key are used:

* `network_id` — one per network, identical in every config file. It is a salt, not a secret.
* Link key — one per gateway–node link. It appears in exactly two files: the gateway's `node` line and that node's `gateway` line.

A gateway with three nodes needs four keys: one `network_id` and three link keys.
Generate each with:

```
./asft -g
```

Rules:

* The two ends of a link must use the same link key.
* All `node` lines in one gateway config must have different keys and different labels.
* `network_id` must differ from every link key.

The configuration is rejected if any of these is violated.

### 2. Write configuration files

Gateway (`gateway.conf`):

```
debug 0
mode gateway
network_id t5HnXmRvNrLLm69yae8q3U5JjWQiCS/p5Jb84+bdwWY=
port /dev/ttyUSB0 1200
retry_timeout 2
backoff_time_max 60

node node01 6LQyTr8KrKbsHa+zkcvEsmL24EiDCbmho7eISrpWHWw=
#node node02 5SQaWtmKF03/JABqXRYg0wsXHCa1MG8J0gi5ipNkOX8=
#node node03 cKgTGG5sTZREDqy9p3qetpTPwUAjT5YpNjYe8OjBXZE=
```

Node (`node01.conf`):

```
debug 0
mode node
network_id t5HnXmRvNrLLm69yae8q3U5JjWQiCS/p5Jb84+bdwWY=
port /dev/ttyUSB1 1200
gateway gw 6LQyTr8KrKbsHa+zkcvEsmL24EiDCbmho7eISrpWHWw=
```

These are example values. They are public and `asft` rejects them, so generate
real keys with `./asft -g` and use those instead.

Debug logging is intended for troubleshooting and should stay `debug 0` in normal operation. When enabled, each successful key exchange logs a short session ID derived from the public key-exchange transcript (both public keys), so the gateway and node logs can be correlated. The ID is not derived from the session key and does not expose key material.

* `t5HnXmRvNrLLm69yae8q3U5JjWQiCS/p5Jb84+bdwWY=` is the `network_id` and is the same in every file.
* `6LQyTr8KrKbsHa+zkcvEsmL24EiDCbmho7eISrpWHWw=` is the same in the gateway's `node node01` line and in node01's `gateway` line.
* `5SQaWtmKF03/JABqXRYg0wsXHCa1MG8J0gi5ipNkOX8=` and `cKgTGG5sTZREDqy9p3qetpTPwUAjT5YpNjYe8OjBXZE=` are different keys, each used by its own node.

Ready-made templates are provided as `gateway.conf.example` and `node01.conf.example` (also `node02`, `node03`).
Copy one without the `.example` suffix and edit it. Real configuration files are ignored by git.

### 3. Verify each link

Run `-c` on both ends:

```
./asft -c gateway.conf
1a62bab27150946f node01

./asft -c node01.conf
1a62bab27150946f gw
```

The fingerprints must match, even though the labels differ. Your fingerprint
depends on your keys, so it will differ from the example above.
A mismatch means the link key or `network_id` is different in the two files. Fix it before continuing.

### 4. Create directories

Directory names come from peer labels: `to_<label>` and `from_<label>`.
Create them in the working directory of `asft`.

On the gateway (for three nodes):

```
mkdir from_node01 from_node02 from_node03
mkdir to_node01 to_node02 to_node03
```

On each node:

```
mkdir from_gw to_gw
```

A file placed in the gateway's `to_node01` arrives in node01's `from_gw`.
A file placed in node01's `to_gw` arrives in the gateway's `from_node01`.

### 5. Start

Run on each host with its own configuration:

```
./asft gateway.conf
./asft node01.conf
```

Run it manually or under `systemd` or `procd`.
There is no daemonize option.

### Sending files

A file is picked up as soon as it appears under a normal name in a `to_<label>` directory.
To avoid sending a half-written file, choose one of these ways, best first:

1. **Best:** create a temporary file whose name begins with a dot (for example `.report.tmp`) in the `to_<label>` directory itself, write it, then rename it to the final name. Names beginning with a dot are ignored by `asft`, and a rename within one directory is atomic.
2. **Second best:** write the file in another directory, then move it into the `to_<label>` directory. Both directories must be on the same filesystem, otherwise the move is a copy and is not atomic.
3. **Not recommended:** write the file directly under its final name in the `to_<label>` directory. `asft` may pick it up before writing is finished, and only part of the file will be transferred.

* Symlinks are not transferred.
* Multiple files are sent in ascending `ctime` order: the file moved in first is sent first.

## Configuration options

### debug

Set to '1' for more verbose logging.

### mode

Either 'gateway' or 'node'.

### network_id

Base64 encoded 256-bit salt for key derivation. This option is mandatory.
It is used as the HKDF salt.

It must be identical on the gateway and every node. Generate it with:

```
./asft -g
```

`network_id` is not a secret, but it should be unique to your network. It
prevents identical peer keys on different networks from producing the same
derived keys. The value must be a valid base64-encoded 256-bit key (exactly 44 characters, with no whitespace).

Config parsing validates that `network_id` conforms to this format and fails to start if invalid.

Changing `network_id` changes all derived keys, so update all peers together.

`network_id` must differ from every peer key. The configuration is rejected otherwise.

### port

Serial port device and baudrate.

Default USB serial port name in Linux is in the form:

```
/dev/ttyUSB0
/dev/ttyUSB1
/dev/ttyUSB2
...
```

When multiple USB serial ports are connected to the same computer, their numbering order is not guaranteed.
Debian and probably some other Linux distributions provide an alternative naming scheme based on USB device serial number.
For example, if the USB serial port number is "ABCD1234":

```
/dev/serial/by-id/usb-FTDI_FT232R_USB_UART_ABCD1234-if00-port0
```

You should use these if available in your system.
Also, make sure the serial port is accessible.
In Debian, the user must be a member of the "dialout" group.

### retry_timeout

(gateway only) Wait for a response for the specified amount of seconds.

If exceeded, the packet will be retransmitted.

### retry_timeout_ping

(gateway only) Wait for a pong for the specified amount of seconds.

When set, overrides `retry_timeout` for ping packets. Ping packets are much shorter than data packets and usually take much less time to transmit, so on a very slow channel this can be set lower than `retry_timeout` to retry a ping sooner instead of waiting the full data timeout.

### retry_timeout_kex

(gateway only) Wait for a key exchange response for the specified amount of seconds.

When set, overrides `retry_timeout` for key exchange packets. Key exchange packets are shorter than data packets and usually take less time to transmit, so on a very slow channel this can be set lower than `retry_timeout` to retry a key exchange sooner instead of waiting the full data timeout.

### backoff_time_max

(gateway only) Maximum backoff time in seconds (default: 60).

When a node does not respond or there is no data to transfer, the gateway will pause that node using exponential backoff:
- Initial pause is 1 second
- Each subsequent timeout doubles the pause time (2s, 4s, 8s, etc.)
- Maximum pause time is limited by `backoff_time_max`
- When a response is received and there is data to transfer, the backoff is reset to zero
- When a "error while processing data packet" condition occurs, either on the gateway or on the node, the backoff is set to half of `backoff_time_max`. The node signals its own error to the gateway with the `err` flag in its response

### serial_packet_loss

Packet loss probability in serial frame receive path (default: 0.0).

This parameter accepts values from 0.0 to 1.0 and controls the probability of dropping received frames before they are reported to the caller.
A value of 0.0 means no packet loss (default), while 1.0 means all packets are dropped.

This option is for testing purposes only, to simulate unreliable communication channels.

### node

(gateway only) Label and base64 256-bit link key for a peer node.

This key must be the same as the key on the `gateway` line in that node's configuration. It is the key for this gateway–node link only; every `node` line on the gateway must use a different key.

The key must be a valid 256-bit key generated with `./asft -g` (exactly 44 base64 characters). Config parsing validates the key format on startup.

Label is used for:

* derivation of incoming and outgoing directory names
* log messages corresponding to particular node

You must use unique labels to prevent confusion. The configuration is rejected if two nodes share a label.

Directory names follow the pattern: `to_label` and `from_label`.
Both directories must be created in advance in the working directory of `asft`.

You can specify multiple nodes for multipoint operation if transmission medium permits.

### gateway

(node only) Label and base64 256-bit link key for the gateway.

This key must be the same as the key on the gateway's `node` line for this node. It is the key for this gateway–node link only; it is not a key shared by all nodes.

The key must be a valid 256-bit key generated with `./asft -g` (exactly 44 base64 characters). Config parsing validates the key format on startup.

Label is used for:

* derivation of incoming and outgoing directory names

Directory names follow the pattern: `to_label` and `from_label`.
Both directories must be created in advance in the working directory of `asft`.

## Protocol

### Roles

The gateway is the initiator of all packet exchange.
It polls its nodes in a round-robin manner.

The node only responds to gateway requests.
It never initiates communication.

### File transfer

`asft` is based on a sequential, bidirectional file transfer protocol.

The context of file transfer is preserved across connectivity loss.
File transfer will resume when connectivity is restored as long as you keep the `asft` process running at both ends.
This is very helpful with slow communication channels.

### Packets

Only three packet lengths appear on the line:

| Packet       | Length  | Carries |
|--------------|---------|---------|
| Long         | 108 bytes | file fragment (100 bytes) and flags |
| Short        | 8 bytes   | flags only |
| Ping/pong    | 10 bytes  | 4-byte nonce and 6-byte MAC |
| Key exchange | 68 bytes  | encrypted X448 public key and MAC |

Data packets have this layout:

| Field   | Size | Notes |
|---------|------|-------|
| tag     | 6 bytes | authentication tag |
| counter | 1 byte  | obfuscated nonce, see Packet protection |
| flags   | 1 byte  | |
| data    | 100 bytes | long packets only |

Key exchange and ping/pong packets have distinct lengths, so they cannot be confused with data packets.
Each packet is sent in a 3-byte frame (a COBS byte and two delimiters), so frames are 111, 71, 13 and 11 bytes long.

### Session key exchange

Packets are protected with a session key, which the gateway and the node establish with a four-way exchange.
A short ping/pong pair first proves that the peer is present and produces a fresh nonce; the X448 exchange is then bound to that nonce.

1. The gateway sends a ping: a 4-byte random nonce `xnonce1` and a 6-byte MAC.
2. The node verifies the MAC, generates `xnonce2`, and answers with a pong: 4 bytes of `xnonce2` and a 6-byte MAC over both nonces.
   Both sides now know `xnonce = xnonce1 || xnonce2`.
   The node stores `xnonce` in a small ring of recent nonces.
3. The gateway sends an ephemeral X448 public key, encrypted and authenticated, with `xnonce` included in the MAC.
   The node tries the nonces in its ring; a match proves that the request belongs to the latest ping/pong.
   The node clears the whole ring and answers with its own ephemeral public key.
4. Both sides derive the session key from the X448 shared secret and both public keys.

The ping is only 10 bytes, so an unanswered attempt costs far less than retransmitting the 68-byte X448 packet.
If the pong or the X448 response is lost, the gateway starts the next attempt with a new ping.
A fresh `xnonce1` is generated for every ping, including retries.
A key exchange request that matches no stored nonce is dropped without a reply.
Once a data packet authenticates under the current session key, the node clears any nonces still buffered; by then they can only be leftovers from forged or replayed pings.

A key exchange packet is 56 bytes of X448 public key followed by a 12-byte MAC.
The public key is encrypted with ChaCha20, using the MAC itself as the 96-bit nonce in the IV; the 32-bit block counter is zero.
The per-direction key exchange encryption and MAC keys are derived from the link key with HKDF when the crypto context is created.
The request MAC covers the request public key and the ping/pong nonce; the response MAC also covers the request public key, binding the response to the request it answers.
Only a holder of the link key can build or read a packet.

Both ends install the new session key as soon as the X448 packet is processed: the gateway on a valid response and the node on a valid request.
There is no separate session-key confirmation packet.
If a replay or forgery leaves the two ends with different keys, data packets stop being answered and the gateway falls back to a fresh ping/pong exchange after its normal retry timeout.

The gateway starts an exchange whenever it has no session key for a node, and when the packet counter of the current session is exhausted.

### Packet protection

Data packets use encrypt-then-MAC. Flags and data are encrypted with ChaCha20, and the tag is a truncated BLAKE2s MAC over the counter and the ciphertext.
Encryption and MAC keys are derived from the session key, separately for each direction.

The counter is the nonce. ChaCha20 takes a 128-bit IV: a 64-bit block counter followed by a 64-bit nonce.
The block counter is left at zero, and the packet counter is placed in the rightmost byte of the IV.
It starts at 1 in each session and grows with every request, including retransmissions.
The node accepts only counters higher than the last one it accepted, which prevents replay.
After 255 packets the gateway discards the session key and runs a new key exchange.

The counter is not sent as is, because that would show how many packets a session has used and when it is renewed.
It is sent through a keyed permutation of the 256 byte values, derived from the session key, with a separate permutation for each direction.
On the line the counters look random and never repeat within a session, and a response does not echo the byte of its request.
The receiver verifies the tag first and then applies the inverse permutation.
This hides traffic patterns only. Security rests on the tag and the keys.

The exact construction is documented in `asft_crypto.c`.

### File transfer and session keys

File transfer outlives session keys.
A file transfer is not tied to the session key it started under and continues across key changes.
A session key covers only 255 packets and a file takes many packets, so several key exchanges normally happen during a single file transfer.
They are invisible to the file layer: the transfer is not restarted, and file authentication does not depend on the session key.

## Security

Each node is addressed by its key only.
Use keys generated with `./asft -g` and never reuse them.
Protect `asft` configuration files, since they contain the keys.

Each peer key is the input keying material for HKDF, and `network_id` is the
HKDF salt. It is not a secret, but it must be identical on all peers and unique
to the network.

* Each transmitted packet is encrypted and authenticated.
* Each file is additionally authenticated. File authentication keys are separate for each direction, so a file cannot be reflected back to its sender.
* Replay of packets is detected. Clocks do not need to be synchronized.
* Session keys are ephemeral, so compromise of a session key does not reveal other sessions.

### Known trade-offs

* **Short packet tag.** Each packet carries a 48-bit authentication tag, chosen to keep per-packet overhead low on slow links. An attacker who can inject packets has about a 2^-48 chance per attempt of forging one. The file header and body MACs are longer and are the end-to-end integrity check.

## License

This project is released under the ISC License. See [LICENSE](LICENSE) for the full text.

Copyright (c) 2026 dimss1979 <dimss1979@yandex.ru>

