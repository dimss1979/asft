# Usage

## Prerequisites

- Linux with a serial (or USB-serial) port accessible to the `asft` process.
- OpenSSL 3.x development libraries are required to build (see [Build](#build)).
- On Debian (and some other distros), add your user to the `dialout` group to access serial devices. Re-login after changing group membership.

## Build

```sh
make
```

Clean build artifacts:

```sh
make clean
```

You can override build variables if needed:

```sh
make CC=clang CFLAGS="..." LDFLAGS="..." LDLIBS="..."
```

## Command line

- Run with a config file:
  ```sh
  ./asft <config_file>
  ```
- Check config and print link fingerprints (no serial port opened, no transfers):
  ```sh
  ./asft -c <config_file>
  ```
  Example output:
  ```text
  1a62bab27150946f node01
  ```
- Generate a new random 256-bit key (base64):
  ```sh
  ./asft -g
  ```

## Keys (practical rules)

`asft` uses two kinds of keys:

- **`network_id`**: one per network, the same in every config file. It is used as HKDF salt (not a secret) and must be unique to your network.
- **Link key**: one per gateway–node link. It appears in exactly two files: the gateway’s `node ...` line and that node’s `gateway ...` line.

Example: a gateway with three nodes needs four keys total (one `network_id` + three link keys).

Generate each key with:

```sh
./asft -g
```

Rules:

- Both ends of a link must use the same link key.
- All `node` lines in one gateway config must use different keys and different labels.
- `network_id` must differ from every link key.

`asft` rejects configs that violate these rules. Example/placeholder values published in docs are rejected; generate real keys.

## Configuration files

Start from the provided examples:

- `gateway.conf.example`
- `node01.conf.example`, `node02.conf.example`, `node03.conf.example`

Copy an example without the `.example` suffix and edit it. Real configuration files are ignored by git in this repository.

For conceptual/background details (roles, security notes, behavior), see [DESIGN.md](DESIGN.md). For the full option reference, see [Configuration options](#configuration-options) below.

## Verify links (`-c`)

Run `-c` on both ends of each link:

```sh
./asft -c gateway.conf
./asft -c node01.conf
```

The fingerprints must match even though labels differ. Example:

```text
1a62bab27150946f node01
1a62bab27150946f gw
```

If fingerprints do not match, the link key or `network_id` differs between the two files. Fix the configs before running transfers.

## Directories

Directory names are derived from peer labels: `to_<label>` and `from_<label>`. Create them in the working directory from which you run `asft`.

Examples:

- Gateway with three nodes (`node01`, `node02`, `node03`):
  ```sh
  mkdir -p from_node01 from_node02 from_node03
  mkdir -p to_node01 to_node02 to_node03
  ```
- Node with gateway label `gw`:
  ```sh
  mkdir -p from_gw to_gw
  ```

Data flow (once): a file placed in the gateway’s `to_node01` arrives in node01’s `from_gw`. A file placed in node01’s `to_gw` arrives in the gateway’s `from_node01`.

## Start

Run on each host with its own config file:

```sh
./asft gateway.conf
./asft node01.conf
```

You can run manually or under a supervisor such as `systemd` or `procd`. There is no built-in daemonize option.

## Sending files (safe pickup)

`asft` picks up a file as soon as it appears under a normal name in a `to_<label>` directory. To avoid sending a half-written file, prefer these approaches (best first):

1. **Best:** create a temporary file whose name begins with a dot (for example `.report.tmp`) in the same `to_<label>` directory, write to it, then rename it to the final name. Dotfiles are ignored by `asft`, and a rename within the same directory is atomic.
2. **Second best:** write the file in another directory on the same filesystem, then move it into `to_<label>`. A move across filesystems is often a copy and is not atomic.
3. **Not recommended:** write the file directly under its final name in `to_<label>`. `asft` may pick it up before writing is finished.

Notes:

- Symlinks are not transferred.
- Multiple files are sent in ascending `ctime` order (the file made available/moved in first is sent first).

## Configuration options

Options are set in the config file (one per line). Comments start with `#`.

### `debug`

Set to `1` for more verbose logging. For normal operation use `0`. When debug logging is enabled, successful key exchanges may log a short session ID derived from the key-exchange transcript to help correlate gateway/node logs (this is not derived from the session key).

### `mode`

Either `gateway` or `node`.

### `network_id`

Base64-encoded 256-bit value used as HKDF salt. Required. Must be identical on the gateway and every node.

- Generate with `./asft -g`.
- Must be valid base64 for a 256-bit key (exactly 44 characters, no whitespace).
- Must differ from every peer/link key.
- Example/placeholder values are rejected.

### `port`

Serial device and baud rate.

Example forms (Linux):

```text
/dev/ttyUSB0 1200
/dev/serial/by-id/usb-FTDI_FT232R_USB_UART_ABCD1234-if00-port0 1200
```

When multiple USB serial adapters are connected, device numbers like `ttyUSB*` may not be stable across reboots; prefer stable by-id paths when available. Ensure the process has permission to access the device (on Debian, typically membership in the `dialout` group).

### `retry_timeout` (gateway only)

Seconds to wait for a response before retransmitting a packet.

### `retry_timeout_ping` (gateway only)

Seconds to wait for a pong. If set, overrides `retry_timeout` for ping packets (pings are small and often need less time on slow links).

### `retry_timeout_kex` (gateway only)

Seconds to wait for a key exchange response. If set, overrides `retry_timeout` for key exchange packets.

### `backoff_time_max` (gateway only)

Maximum backoff time in seconds (default: `60`). When a node does not respond or there is nothing to transfer, the gateway uses exponential backoff for that node (starting at 1 second, doubling up to this maximum). Backoff resets when there is useful progress/response as designed; error conditions may set backoff to about half of `backoff_time_max` (see [DESIGN.md](DESIGN.md) for conceptual behavior).

### `serial_packet_loss` (testing only)

Probability in the range `0.0`–`1.0` to drop received serial frames before processing. Default `0.0`. Intended for testing unreliable links.

### `node` (gateway only)

```text
node <label> <base64_256bit_key>
```

Defines a peer node: the key must match the node’s `gateway` line for this link. Each `node` entry on the gateway must use a different key and a different label. Labels drive directory names (`to_<label>`, `from_<label>`). Create those directories in the working directory before running.

### `gateway` (node only)

```text
gateway <label> <base64_256bit_key>
```

Defines the gateway for this node: the key must match the gateway’s `node` line for this node. Label drives directory names (`to_<label>`, `from_<label>`). Create those directories in the working directory before running.

## Operational limits and notes (short)

- Default file size limit is **1,000,000 bytes** (as documented in the project overview).
- Filenames: files whose names begin with a dot are never sent and are rejected on receipt. Names containing `/`, `\`, or control characters are skipped. Only readable regular files are sent; symlinks are ignored.