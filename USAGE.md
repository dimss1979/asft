# Using asft

This guide covers setting up a gateway and its nodes, running transfers, and
all configuration options.

## Requirements

- Linux with a serial or USB-to-serial port.
- OpenSSL 3.x development headers to build.
- Permission to open the serial device. On Debian and similar systems, add
  your user to the `dialout` group and log in again.

## Build

```sh
make
```

Use `make clean` to remove build artifacts. `CC`, `CFLAGS`, `LDFLAGS`, and
`LDLIBS` can be overridden on the `make` command line.

## Command line

```sh
./asft <config_file>        # run
./asft -c <config_file>     # check config and print link fingerprint
./asft -g                   # generate a key
```

`-c` does not open the serial port or transfer anything. It prints the
fingerprint derived from the link's keys and `network_id`, for example:

```text
1a62bab27150946f node01
```

The label at the end differs on each side; the fingerprint must be the same.

## Set up keys

There are two kinds of keys:

- **`network_id`**: one per network. It appears in every config file and must
  be the same everywhere. It is used as a key-derivation salt, not as a secret.
- **Link key**: one per gateway–node link. The same key appears in the
  gateway's `node` line and that node's `gateway` line.

A gateway with three nodes needs four keys: one `network_id` and three link
keys. Generate each one separately:

```sh
./asft -g
```

Keys are 256-bit values in base64 (44 characters). Both ends of a link must
use the same link key. Every node entry on a gateway must have a distinct link
key and label, and `network_id` must differ from every link key. `asft` refuses
configs that break these rules, including the placeholder keys in the example
files.

## Configure the gateway and nodes

Start from the example files:

- `gateway.conf.example`
- `node01.conf.example`
- `node02.conf.example`
- `node03.conf.example`

Copy each to a file without `.example` and edit it. Real config files are
ignored by git in this repository.

A gateway config looks like this:

```text
debug 0
mode gateway
network_id <network key>
port /dev/ttyUSB0 1200
retry_timeout 2
backoff_time_max 60

node node01 <link key for node01>
node node02 <link key for node02>
```

A node config looks like this:

```text
debug 0
mode node
network_id <network key>
port /dev/ttyUSB1 1200
gateway gw <link key for this node>
```

Each `node` and `gateway` entry has a label and a key. The labels determine the
directory names used to exchange files. The gateway's `node node01 ...` key
must match node01's `gateway gw ...` key.

## Verify the configuration

Run `-c` on both ends of every link:

```sh
./asft -c gateway.conf
./asft -c node01.conf
```

The fingerprints must match:

```text
gateway: 1a62bab27150946f node01
node01:  1a62bab27150946f gw
```

If they differ, the link key or `network_id` does not match between the two
files.

## Create transfer directories

Create directories in the working directory where `asft` will run. For a
gateway with nodes `node01`, `node02`, and `node03`:

```sh
mkdir -p from_node01 from_node02 from_node03
mkdir -p to_node01 to_node02 to_node03
```

For a node whose gateway label is `gw`:

```sh
mkdir -p from_gw to_gw
```

A file placed in the gateway's `to_node01` is delivered to node01's `from_gw`.
A file placed in node01's `to_gw` is delivered to the gateway's `from_node01`.

## Run

Start `asft` on the gateway and on each node with its own config:

```sh
./asft gateway.conf
./asft node01.conf
```

`asft` runs in the foreground and has no daemon mode. Use `systemd`, `procd`,
or another supervisor if you want it started and restarted automatically.

## Sending files safely

`asft` sends any normal file as soon as it appears in a `to_<label>`
directory. If you write directly to the final filename, `asft` can pick up a
partially written file.

To avoid this, create a temporary dotfile in the same directory, write the
whole file, then rename it to the final name:

```sh
# In the gateway's to_node01 directory:
$EDITOR .report.tmp
mv .report.tmp report.txt
```

Dotfiles are ignored, and renaming within the same directory is atomic. Moving
a completed file in from another directory on the same filesystem also works.
Writing directly to the final name is not recommended.

Other behavior to know:

- Only readable regular files are sent. Symlinks are skipped.
- Files are sent in ascending `ctime` order: the file made available first is
  sent first.
- The default maximum file size is 1,000,000 bytes.
- Files whose names begin with a dot are ignored when sending and rejected on
  receipt.
- Files whose names contain `/`, `\`, or control characters are skipped.

## Configuration reference

Options go one per line in the config file. Lines starting with `#` are
comments.

### `debug`

`0` for normal logging, `1` for verbose logging. Debug output may include a
short session ID from each key exchange to help correlate gateway and node
logs. The ID is derived from the key-exchange transcript, not from the session
key.

### `mode`

`gateway` or `node`.

### `network_id`

Required. Base64-encoded 256-bit value, identical on the gateway and every
node. Generate with `./asft -g`. It must be valid base64 of exactly 44
characters with no whitespace, must differ from every link key, and must not
be an example value.

### `port`

Serial device and baud rate, separated by a space:

```text
port /dev/ttyUSB0 1200
```

USB device names such as `ttyUSB0` can change across reboots. Prefer a stable
path when available:

```text
port /dev/serial/by-id/usb-FTDI_FT232R_USB_UART_ABCD1234-if00-port0 1200
```

`port` can also point to a pseudo-terminal device, such as a PTY created by a
software modem. In that case the baud rate is ignored, but it must still be
present in the config as a valid baud rate.

### `retry_timeout` (gateway only)

Seconds to wait for a reply before resending a packet.

### `retry_timeout_ping` (gateway only)

Seconds to wait for a pong. If set, this overrides `retry_timeout` for ping
packets.

### `retry_timeout_kex` (gateway only)

Seconds to wait for a key-exchange reply. If set, this overrides
`retry_timeout` for key-exchange packets.

### `backoff_time_max` (gateway only)

Maximum backoff in seconds, default `60`. When a node does not reply or has
nothing to transfer, the gateway waits for that node using exponential backoff:
starting at 1 second and doubling up to this limit. Backoff resets when the
node makes progress. Some error responses set the backoff to half of this
value.

### `serial_packet_loss` (testing only)

Probability from `0.0` to `1.0` that a received serial frame is dropped before
processing. Default `0.0`. This is for testing unreliable links.

### `node` (gateway only)

```text
node <label> <base64_key>
```

Adds a node. The key must match that node's `gateway` key. Each node needs a
unique label and key. The label determines the `to_<label>` and `from_<label>`
directory names.

### `gateway` (node only)

```text
gateway <label> <base64_key>
```

Sets the gateway for this node. The key must match the gateway's `node` line
for this node. The label determines the `to_<label>` and `from_<label>`
directory names.
