# Profile configuration

Use an owner-only directory for each profile. Nexus creates a new profile with mode 0700 and its database and lock file with mode 0600. Existing profiles must have equivalent private permissions. Choose a short profile path to stay within Linux Unix-socket path limits.

Pass a JSON file to `node start --limits PATH`. Omitted settings use these defaults.

```json
{
  "hops": 8,
  "ttl_ms": 604800000,
  "history_ms": 2592000000,
  "database_mib": 512,
  "relay_bytes": 134217728,
  "neighbor_bytes": 33554432,
  "queue_rows": 16384,
  "file_bytes": 134217728,
  "active_transfers": 4
}
```

The hop limit counts link traversals and accepts values from 1 to 16. Origin lifetimes range from 1 second to 30 days. History thresholds range from 1 second to 365 days. Live replay records stay until their envelope expires. History cleanup runs in batches. Retention controls logical records and SQLite page reuse. The main database page limit ranges from 16 MiB to 4 GiB. Allow additional space for the rollback journal and for files explicitly exported by the user.

The engine accepts 64 to 65,536 relay rows and limits any immediate neighbor to half that allowance, plus bounded control reserves. Removing a peer stops new application exchanges with it. Use `contact unpin` to revoke a contact locally and invalidate their direct sessions. For a replacement, verify and pin the new card on an independent channel, then establish fresh sessions. Group owners must update group membership separately.

If a direct session's first Welcome expires before it reaches the recipient, clear the stale direct session by unpinning and re-verifying the contact on both endpoints. Use a fresh one-time package or let Nexus request one over the mesh.

The maximum configured file size is 128 MiB and a profile reserves up to 256 MiB for staged and completed file data. Limits can cause the sender to wait for progress or the receiver to reject a transfer. Transfer state persists until expiry or normal retention cleanup. Delete exported plaintext through your operating system.

Use a reachable, explicitly configured multiaddress to connect across networks, subject to local firewall policy. For local tests, bind both transports to high ports on loopback. mDNS works within the local multicast domain. Running a profile, joining a mesh, and simulating partitions require no privileged networking.
