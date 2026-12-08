# Nexus

[![Nexus CI](https://github.com/hymandot/Nexus/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hymandot/Nexus/actions/workflows/ci.yml)

Nexus is an encrypted mesh messenger for Linux. It stores messages locally and forwards them through approved neighbors over TCP or QUIC. A message can travel across a series of brief contacts even when its sender and recipient are never reachable at the same time. Nexus supports direct and group chats, resumable file transfers, and a terminal interface.

Nexus is a development preview. The [security model](SECURITY.md) describes what relays can observe, how local data is protected, and which parts have audit coverage.

## Simulate a partition

Install the pinned stable Rust toolchain with rustup. A fresh build needs a C compiler, make, pkg-config, OpenSSL development headers, and access to the Cargo registry or a cached copy of the lockfile dependencies. The workspace limits Cargo to two build jobs.

```sh
cargo build --locked
export PATH="$PWD/target/debug:$PATH"
nexus sim run --scenario five-node-partition --seed 42 --json
```

The seeded five-node scenario shows how messages move when contacts come and go. The simulator needs no sockets, internet connection, or privileges. Live nodes bind to loopback on TCP 17830 and UDP 17831 by default. Use `node start --lan` to bind to IPv4 interfaces and enable local mDNS discovery. Explicit TCP or QUIC multiaddresses work in environments where multicast is unavailable. Multiple nodes on one host can use distinct loopback ports.

## Crate layout

| Crate | Responsibility |
| --- | --- |
| [`crates/core/`](crates/core) | Messaging, durable queues, and profile state |
| [`crates/net/`](crates/net) | TCP and QUIC transport and neighbor communication |
| [`crates/nexus/`](crates/nexus) | Daemon, command line, and terminal interface |
| [`crates/sim/`](crates/sim) | Deterministic simulation of contact patterns and partitions |

## Send a message between two local nodes

Create two private profiles and start each node in its own terminal. Nexus will prompt for the profile passphrase. Use a strong, unique passphrase.

```sh
nexus --profile alice node init
nexus --profile bob node init
nexus --profile alice node start --tcp /ip4/127.0.0.1/tcp/17830 --quic /ip4/127.0.0.1/udp/17831/quic-v1
nexus --profile bob node start --tcp /ip4/127.0.0.1/tcp/17832 --quic /ip4/127.0.0.1/udp/17833/quic-v1
```

The following commands use `ALICE_ID` and `BOB_ID` from each profile's identity output. Each endpoint must approve its neighbor. Supply an address on at least one side so it can dial.

```sh
nexus --profile alice peer approve "$BOB_ID" --address /ip4/127.0.0.1/tcp/17832
nexus --profile bob peer approve "$ALICE_ID"
nexus --profile alice contact card | jq -r .card > alice.card
nexus --profile bob contact card | jq -r .card > bob.card
nexus contact inspect alice.card
nexus contact inspect bob.card
```

Confirm the full fingerprints with the contact using an independent channel, then pin the cards. A route can include relays that are approved as neighbors on each link. Endpoint contact verification is separate from neighbor approval.

```sh
nexus --profile alice contact pin bob.card --fingerprint "$BOB_FINGERPRINT" --alias Bob
nexus --profile bob contact pin alice.card --fingerprint "$ALICE_FINGERPRINT" --alias Alice
printf '%s' 'Hello from Alice' | nexus --profile alice message send "$BOB_ID"
nexus --profile bob message list
nexus --profile alice tui
```

The first direct message queues while the nodes exchange a one-time MLS KeyPackage. To provision the first encrypted send out of band, have Bob run `nexus --profile bob contact export-prekey --for "$ALICE_ID" > bob.prekey.json` once Alice's card is pinned. Alice can import it via `nexus --profile alice contact import-prekey bob.prekey.json`. The package can be presented only by the intended initiator and expires.

## Operations

- Use `node status`, `node stop`, `peer list`, and `diagnostics` to inspect and manage a running daemon. CLI commands report structured JSON.
- Nexus can establish a direct session in the background to deliver an invitation. The owner runs `group create` and `group invite GROUP PEER`. The recipient runs `group invitations` and `group accept TOKEN`. Members send using `message send GROUP --group`. Use `group remove` to remove a member and `group reinvite` for owner-approved recovery with a fresh Welcome.
- Stage a regular file with `file offer TARGET PATH`. Add `--group` for a group offer. Recipients run `file list` and `file accept ID`. Once complete, `file export ID PATH` writes to a new local path. `file cancel ID` cancels a local transfer. Exported files use the recipient's filesystem and pass beyond Nexus profile encryption.
- Use `message list --conversation ID --before CURSOR --limit 30` for history pages. The returned cursor is exclusive on the next page. Sending a message takes UTF-8 from stdin. The sender sees queued, partial, delivered, or expired. A delivery receipt confirms durable endpoint acceptance. Reading the conversation is a separate user action.
- Use Tab to switch TUI tabs, arrows to choose a row, Enter to open a conversation or accept an offer, and `n` to compose. Peers and topology shows the local node's observed neighbor links.
- Supply `--passphrase-fd N` for a noninteractive startup with an inherited descriptor. Keep secrets out of arguments and shell history. The daemon accepts local commands from the same Linux UID. A profile can be opened by one Nexus process at a time.
- Pass `node start --limits path.json` to override the settings in [the profile configuration guide](docs/operations.md). Use `nexus --help` for command syntax.

[Protocol](docs/protocol.md) · [Operations](docs/operations.md) · [Verification and benchmark results](docs/verification.md) · [MIT license](LICENSE)
