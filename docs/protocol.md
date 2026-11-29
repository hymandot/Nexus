# Mesh protocol version 1

## Transport and routing

Nexus uses libp2p TCP with Noise and Yamux, and libp2p QUIC v1. The application stream name is `/nexus/mesh/1`. Each request carries one bounded envelope and receives a one-byte custody response. A peer retains its own stored route state after acknowledgments and reconnects. Custody codes are 1 for stored, 2 for rejected, and 3 for busy. The receiver answers stored only after committing the envelope, a replay marker, or a pending endpoint record. A repeated busy response leaves the attempt eligible for retry after backoff.

A version-1 envelope consists of the following fields, in order.

| Field | Width |
| --- | ---: |
| Magic `NX1` and kind | 4 bytes |
| Origin and destination Ed25519 public keys | 64 bytes |
| Creation and expiry in Unix milliseconds, unsigned big endian | 16 bytes |
| Signed hop ceiling | 1 byte |
| Random nonce | 16 bytes |
| Traversed hops | 1 byte |
| Ed25519 signature | 64 bytes |
| Payload | Remaining frame bytes |

Kinds are bootstrap (0), MLS application (1), file chunk (2), destination receipt (3), and MLS group commit (4). The signed input is the NUL-terminated domain `nexus/mesh/envelope/v1`, the fields up to the traversed-hop byte, and SHA-256 of the payload. SHA-256 of the signed input is the envelope ID. The hop field is mutable and advances at each honest hop. The ingress link must match the origin for a first-hop frame. Frames can travel through approved neighbors who have no endpoint contact relationship.

Each node records the lowest hop count observed and the best custody result per neighbor. A route sends a stored envelope to a bounded set of eligible connected neighbors, skipping its ingress neighbor. An envelope that reaches its signed hop ceiling may be accepted at the destination and cannot be forwarded further by an honest relay. Envelopes are bounded at 128 KiB and by a maximum 30-day lifetime. Creation times up to five minutes ahead are tolerated.

Destination receipts are ordinary signed envelopes whose payload is the original envelope ID. A receipt matches the original destination as signer and the original sender as destination. An endpoint commits the receipt and processed application state together. Group messages have separate routed envelopes and receipt records per recipient. Relays can discard matching original payloads after validating the signed receipt and retain tombstones through expiry.

## Authentication and encryption

A contact card binds the endpoint's long-term libp2p Ed25519 key and separate MLS Ed25519 signing key. Operators compare a SHA-256 fingerprint over these public keys with the contact. MLS Basic Credentials carry the signed binding. Both the leaf signing key and the signed credential are checked before accepting a peer. Direct bootstrap messages carry public key material under signed, expiring envelopes. Each issued KeyPackage is bound to a particular requester and accepted Welcome reference. Nexus uses the MLS X25519 and ChaCha20-Poly1305 ciphersuite with the ratchet-tree extension.

Each endpoint may initiate a two-member direct MLS session. Simultaneous initiations can coexist inside a single user conversation. The group owner signs membership changes through the MLS state machine. Applications validate the author, credential bindings, and tree membership when processing Welcomes and commits. A future epoch can trigger a bounded request to replay owner commits. An expired history requires fresh authorization and a Welcome.

Files use an MLS application message to distribute the file ID, name, size, SHA-256 digest, and a random transfer key. The sender waits for acceptance. Chunk frames carry the file ID and random 24-byte nonce outside XChaCha20-Poly1305. The chunk index and bytes are encrypted. Additional authenticated data binds the transfer and origin, expected digest, and size. The endpoint validates the expected length and keeps a durable chunk record. The receiver sends a completion message after verifying the whole file digest.
