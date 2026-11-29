# Security model

Nexus assumes the verified endpoint device, local Linux user, running daemon, and operating system are trustworthy. It assumes users compare contact fingerprints through an independent authenticated channel. Approved neighbors may be curious, compromised, unavailable, or malicious. A locally verified owner has authority over group membership and may add an identity after establishing a verified direct contact.

A passive observer and relays cannot decrypt application contents without the relevant endpoint or file keys. Relays and adjacent network observers can infer traffic timing, ciphertext lengths, connectivity, and routable peer identifiers. A relay can correlate receipts and chunk traffic and observe public bootstrap data and MLS framing. LAN discovery advertises the local Peer ID and addresses to the multicast domain. Nexus sends no telemetry and routinely logs no payloads or secrets. The simulator emits scenario milestones using fictional node labels.

Signed envelopes, checked destination receipts, persistently deduplicated IDs, MLS ratchets, and one-time KeyPackages constrain impersonation and replay. The network-wide hop ceiling assumes honest relays report traversal counts correctly. A compromised neighbor can lie about hop counts, drop frames, or fill its quotas. Limits constrain local resource use, and bounded queues can reject legitimate traffic when saturated. No protocol can deliver through a permanently disconnected topology. Clocks must be reasonably synchronized so valid traffic falls within its expiry window.

MLS membership updates protect content encrypted after the sender has applied the relevant epoch. Members who still have an older epoch can read messages encrypted under those keys. Nexus retains two older epoch secrets for delayed delivery. Old-epoch members may already have received plaintext or file keys. A group owner can deliberately equivocate, and an isolated member may be unable to identify a conflicting branch. Recovery requires the owner and explicit recipient acceptance. Rekey or re-provision a conversation if a participating device or credential is compromised.

SQLCipher encrypts local history, MLS keys, queues, and staged file content. A strong unlock passphrase is essential for resistance to offline guessing. An attacker with local control while the profile is unlocked can read plaintext or use the daemon as the same Linux user. Restoring a prior database can roll back MLS or replay state. Filesystem snapshots, backups, swap, application exports, and copied plaintext affect deletion and secrecy guarantees. Use a trusted host and manage backups and exported files accordingly.

OpenMLS and libsodium provide cryptographic implementations. The SRLabs OpenMLS audit covers OpenMLS within the scope of its published report. Nexus routing, local control, storage integration, and membership policy require their own review before deployment where life safety or exposure of critical secrets is at stake.

## Dependency audit status

The first GitHub Actions audit on November 29, 2026 flagged five RustSec advisories in the committed dependency graph. Treat this revision as a development preview and resolve the dependency findings before production deployment. The CI audit remains enabled. A lockfile match identifies an affected dependency version and requires a separate assessment of whether the application can reach the affected code.

| Locked dependency | RustSec advisories |
| --- | --- |
| `crypto-bigint` 0.5.5 | [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) |
| `curve25519-dalek` 4.1.3 | [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) |
| `libcrux-kem` 0.0.9 | [RUSTSEC-2026-0330](https://rustsec.org/advisories/RUSTSEC-2026-0330.html), [RUSTSEC-2026-0331](https://rustsec.org/advisories/RUSTSEC-2026-0331.html) |
| `libsqlite3-sys` 0.35.0 | [RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459.html) |

See the [initial GitHub Actions run](https://github.com/hymandot/Nexus/actions/runs/46293067080) for the audit output and build checks.

## Reporting vulnerabilities

Report vulnerabilities privately to the repository maintainer using the host's private security-reporting feature when available. Include the affected version, reproduction conditions, and observed impact. Redact real profile data and secret keys. Verify a private maintainer contact before sending confidential material.
