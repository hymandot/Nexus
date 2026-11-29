# Verification and benchmarks

## Checks

```sh
cargo fmt --all
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo bench --locked -p nexus-core --bench engine
```

GitHub Actions additionally checks the lockfile against RustSec advisories and parses first-party Rust sources to enforce the source-comment policy. Real transport tests use only ephemeral loopback ports. LAN discovery is opt-in and needs a multicast-capable interface in live use.

The workflow publishes the smoke run JSON in the GitHub Actions job summary.

## Five-node partition

```sh
nexus sim run --scenario five-node-partition --seed 42 --json > first.json
nexus sim run --scenario five-node-partition --seed 42 --json > second.json
cmp first.json second.json
```

The line A–B–C–D–E starts with C–D down. After C stores the envelope, A–B goes down and C restarts. C–D reconnects and E commits the message. While A remains disconnected, E's signed receipt returns to C. The harness then partitions C–D again and reconnects A–B. It asserts that E held exactly one copy and that A updated delivery only after the receipt crossed the second partition. Network choices are seeded. MLS identities and nonces use OS randomness.

The [saved seed-42 trace](results/five-node-partition.json) was reproduced byte for byte on a second run under a 4 GiB process address-space cap in a sandbox that blocks sockets.

## Reproducible measurement

```sh
cargo build --release --locked -p nexus
target/release/nexus bench run --seed 42 --messages 100
cargo bench --locked -p nexus-core --bench engine
```

Run the end-to-end command in a fresh process for each repetition. The scenario sends 640-byte messages across five nodes with a fixed partition, link jitter, and seeded loss. Reliability counts confirmed sender receipts as delivery. Expiry counts messages lacking such a receipt before the virtual delivery deadline. Report latency as virtual milliseconds from enqueue to accepted receipt. Throughput uses wall-clock time and includes application encryption, encrypted persistence, and simulated transport. Process CPU time is user plus kernel time during the workload and may exceed the elapsed wall-clock time. Peak RSS is the Linux process high-water mark and includes initialization. The output records the measured workload, seed, host, compiler, and build profile.

Criterion results measure isolated envelope verification and forwarding, encrypted profile reads, and chunk encryption. These figures describe the specific CPU and workload. A network simulation result does not establish live TCP or QUIC throughput.

The [saved 100-message run](results/benchmark-seed-42.json) uses the unoptimized development build and the same 4 GiB process address-space cap. The [Criterion quick-run estimates](results/criterion-debug.json) also use the unoptimized development build. Use the release commands above to measure optimized deployment performance on your own machine.
