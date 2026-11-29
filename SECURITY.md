# Security model

Nexus assumes the verified endpoint device, local Linux user, running daemon, and operating system are trustworthy. It assumes users compare contact fingerprints through an independent authenticated channel. Approved neighbors may be curious, compromised, unavailable, or malicious. A locally verified owner has authority over group membership and may add an identity after establishing a verified direct contact.

A passive observer and relays cannot decrypt application contents without the relevant endpoint or file keys. Relays and adjacent network observers can infer traffic timing, ciphertext lengths, connectivity, and routable peer identifiers. A relay can correlate receipts and chunk traffic and observe public bootstrap data and MLS framing. LAN discovery advertises the local Peer ID and addresses to the multicast domain. Nexus sends no telemetry and routinely logs no payloads or secrets. The simulator emits scenario milestones using fictional node labels.

Signed envelopes, checked destination receipts, persistently deduplicated IDs, MLS ratchets, and one-time KeyPackages constrain impersonation and replay. The network-wide hop ceiling assumes honest relays report traversal counts correctly. A compromised neighbor can lie about hop counts, drop frames, or fill its quotas. Limits constrain local resource use, and bounded queues can reject legitimate traffic when saturated. No protocol can deliver through a permanently disconnected topology. Clocks must be reasonably synchronized so valid traffic falls within its expiry window.

MLS membership updates protect content encrypted after the sender has applied the relevant epoch. Members who still have an older epoch can read messages encrypted under those keys. Nexus retains two older epoch secrets for delayed delivery. Old-epoch members may already have received plaintext or file keys. A group owner can deliberately equivocate, and an isolated member may be unable to identify a conflicting branch. Recovery requires the owner and explicit recipient acceptance. Rekey or re-provision a conversation if a participating device or credential is compromised.

SQLCipher encrypts local history, MLS keys, queues, and staged file content. A strong unlock passphrase is essential for resistance to offline guessing. An attacker with local control while the profile is unlocked can read plaintext or use the daemon as the same Linux user. Restoring a prior database can roll back MLS or replay state. Filesystem snapshots, backups, swap, application exports, and copied plaintext affect deletion and secrecy guarantees. Use a trusted host and manage backups and exported files accordingly.

OpenMLS and libsodium provide cryptographic implementations. The SRLabs OpenMLS audit covers OpenMLS within the scope of its published report. Nexus routing, local control, storage integration, and membership policy require their own review before deployment where life safety or exposure of critical secrets is at stake.

## Dependency audit status

| Finding from the initial audit | Treatment |
| --- | --- |
| [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) | The OpenMLS 0.10 release candidate updates `crypto-bigint` to 0.7.11. |
| [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) | Linux builds use `curve25519-dalek` 5.1.0. Snow retains 4.1.3 in the lockfile for its WebAssembly resolver. CI verifies the older crate stays out of both supported Linux dependency graphs before allowing this advisory exception. Nexus supports stable Rust on Linux. |
| [RUSTSEC-2026-0330](https://rustsec.org/advisories/RUSTSEC-2026-0330.html), [RUSTSEC-2026-0331](https://rustsec.org/advisories/RUSTSEC-2026-0331.html) | The HPKE update brings `libcrux-kem` to 0.0.11. |
| [RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459.html), [RUSTSEC-2026-0502](https://rustsec.org/advisories/RUSTSEC-2026-0502.html) | `libsqlite3-sys` was upgraded to 0.39.1. Its SQLCipher engine still uses SQLite 3.53.4. Nexus compiles out write-ahead logging and refuses to open a profile unless SQLCipher reports `OMIT_WAL`. This removes the affected WAL code and is the basis for the `sqlcipher-src` advisory exception. Nexus uses rollback journals. |

GitHub Actions runs RustSec checks on the full lockfile with the two documented exceptions. Other vulnerability findings fail the audit.

## Reporting vulnerabilities

Report vulnerabilities privately to the repository maintainer using the host's private security-reporting feature when available. Include the affected version, reproduction conditions, and observed impact. Redact real profile data and secret keys. Verify a private maintainer contact before sending confidential material.
