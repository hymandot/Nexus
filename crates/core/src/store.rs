use std::{
    fs::{DirBuilder, File, OpenOptions},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, types::Value};
use serde::{Deserialize, Serialize};

pub const DAY: u64 = 86_400_000;

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub hops: u8,
    pub ttl_ms: u64,
    pub history_ms: u64,
    pub database_mib: u32,
    pub relay_bytes: u64,
    pub neighbor_bytes: u64,
    pub queue_rows: u64,
    pub file_bytes: u64,
    pub active_transfers: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            hops: 8,
            ttl_ms: 7 * DAY,
            history_ms: 30 * DAY,
            database_mib: 512,
            relay_bytes: 128 * 1024 * 1024,
            neighbor_bytes: 32 * 1024 * 1024,
            queue_rows: 16_384,
            file_bytes: 128 * 1024 * 1024,
            active_transfers: 4,
        }
    }
}

impl Limits {
    pub fn validate(self) -> Result<Self> {
        ensure!((1..=16).contains(&self.hops), "hops must be 1 to 16");
        ensure!(
            (1_000..=30 * DAY).contains(&self.ttl_ms),
            "invalid message lifetime"
        );
        ensure!(
            (1_000..=365 * DAY).contains(&self.history_ms),
            "invalid history lifetime"
        );
        ensure!(
            (16..=4096).contains(&self.database_mib),
            "invalid database cap"
        );
        ensure!(
            (256 * 1024..=1024 * 1024 * 1024).contains(&self.relay_bytes),
            "invalid relay cap"
        );
        ensure!(
            (128 * 1024..=self.relay_bytes).contains(&self.neighbor_bytes),
            "invalid neighbor cap"
        );
        ensure!(
            (64..=65_536).contains(&self.queue_rows),
            "invalid queue cap"
        );
        ensure!(
            (1..=128 * 1024 * 1024).contains(&self.file_bytes),
            "invalid file cap"
        );
        ensure!(
            (1..=16).contains(&self.active_transfers),
            "invalid transfer cap"
        );
        Ok(self)
    }
}

const SCHEMA: &str = r#"
CREATE TABLE identity (one INTEGER PRIMARY KEY CHECK(one=1), root_key BLOB NOT NULL, mls_key BLOB NOT NULL);
CREATE TABLE contacts (id BLOB PRIMARY KEY, card BLOB, alias TEXT NOT NULL DEFAULT '', neighbor INTEGER NOT NULL DEFAULT 0, address TEXT);
CREATE TABLE frames (
 seq INTEGER PRIMARY KEY, id BLOB UNIQUE NOT NULL, origin BLOB NOT NULL, dest BLOB NOT NULL,
 expires INTEGER NOT NULL, hops INTEGER NOT NULL, max_hops INTEGER NOT NULL, ingress BLOB, via BLOB, kind INTEGER NOT NULL,
 raw BLOB, pending INTEGER NOT NULL DEFAULT 0, next_attempt INTEGER NOT NULL DEFAULT 0,
 receipt BLOB, terminal INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX frames_expiry ON frames(expires);
CREATE INDEX frames_ingress ON frames(ingress);
CREATE INDEX frames_pending ON frames(pending, next_attempt, seq);
CREATE TABLE attempts (
 frame BLOB NOT NULL REFERENCES frames(id) ON DELETE CASCADE, peer BLOB NOT NULL,
 hops INTEGER NOT NULL, acked INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0,
 next_attempt INTEGER NOT NULL, PRIMARY KEY(frame,peer)
);
CREATE TABLE sessions (
 id BLOB PRIMARY KEY, peer BLOB NOT NULL, initiator BLOB NOT NULL, UNIQUE(peer,initiator)
);
CREATE TABLE prekeys (
 token BLOB PRIMARY KEY, peer BLOB NOT NULL, scope BLOB, data BLOB NOT NULL,
 expires INTEGER NOT NULL, local INTEGER NOT NULL, key_ref BLOB, UNIQUE(peer,scope,local)
);
CREATE TABLE requests (
 peer BLOB PRIMARY KEY, token BLOB NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE pending_control (
 seq INTEGER PRIMARY KEY, peer BLOB NOT NULL, content BLOB NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE mesh_groups (
 id BLOB PRIMARY KEY, owner BLOB NOT NULL, title TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
 recovery INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE invitations (
 token BLOB PRIMARY KEY, id BLOB NOT NULL, peer BLOB NOT NULL, title TEXT NOT NULL,
 incoming INTEGER NOT NULL, accepted INTEGER NOT NULL DEFAULT 0, expires INTEGER NOT NULL,
 UNIQUE(id,peer,incoming)
);
CREATE TABLE commits (
 id BLOB NOT NULL, epoch INTEGER NOT NULL, data BLOB NOT NULL, recipients BLOB NOT NULL,
 expires INTEGER NOT NULL, PRIMARY KEY(id,epoch)
);
CREATE TABLE catchup (
 id BLOB PRIMARY KEY, epoch INTEGER NOT NULL, retry INTEGER NOT NULL
);
CREATE TABLE messages (
 seq INTEGER PRIMARY KEY, id BLOB UNIQUE NOT NULL, conversation BLOB NOT NULL,
 is_group INTEGER NOT NULL, origin BLOB NOT NULL, text TEXT NOT NULL,
 created INTEGER NOT NULL, expires INTEGER NOT NULL, direction INTEGER NOT NULL,
 pending INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX messages_conversation ON messages(conversation,seq);
CREATE TABLE deliveries (
 message BLOB NOT NULL REFERENCES messages(id) ON DELETE CASCADE, dest BLOB NOT NULL,
 envelope BLOB UNIQUE NOT NULL, delivered INTEGER, PRIMARY KEY(message,dest)
);
CREATE TABLE transfers (
 id BLOB PRIMARY KEY, conversation BLOB NOT NULL, origin BLOB NOT NULL, is_group INTEGER NOT NULL,
 epoch INTEGER NOT NULL, name TEXT NOT NULL, size INTEGER NOT NULL, hash BLOB NOT NULL,
 key BLOB, expires INTEGER NOT NULL, state INTEGER NOT NULL
);
CREATE TABLE file_recipients (
 id BLOB NOT NULL REFERENCES transfers(id) ON DELETE CASCADE, peer BLOB NOT NULL,
 state INTEGER NOT NULL, next_index INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(id,peer)
);
CREATE TABLE file_sent (
 id BLOB NOT NULL REFERENCES transfers(id) ON DELETE CASCADE, peer BLOB NOT NULL,
 idx INTEGER NOT NULL, envelope BLOB UNIQUE NOT NULL, received INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(id,peer,idx)
);
CREATE TABLE chunks (
 id BLOB NOT NULL REFERENCES transfers(id) ON DELETE CASCADE, idx INTEGER NOT NULL,
 bytes BLOB NOT NULL, PRIMARY KEY(id,idx)
);
PRAGMA user_version=1;
"#;

pub fn private_directory(path: &Path) -> Result<()> {
    if !path.exists() {
        DirBuilder::new().mode(0o700).recursive(true).create(path)?;
    }
    let metadata = path.symlink_metadata()?;
    ensure!(
        metadata.is_dir()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.permissions().mode() & 0o077 == 0,
        "profile directory must be owned by this user with mode 0700"
    );
    Ok(())
}

fn profile_file(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.permissions().mode() & 0o077 == 0
            && metadata.nlink() == 1,
        "profile file must be a private, singly linked regular file"
    );
    Ok(file)
}

pub fn open(path: &Path, password: &str, limits: Limits) -> Result<(Connection, File)> {
    ensure!(
        (12..=1024).contains(&password.len()) && !password.contains('\0'),
        "unlock passphrase must contain 12 to 1024 bytes"
    );
    let wal_omitted: bool = Connection::open_in_memory()?.query_row(
        "SELECT sqlite_compileoption_used('OMIT_WAL')",
        [],
        |row| row.get(0),
    )?;
    ensure!(wal_omitted, "SQLCipher must be built without WAL support");
    private_directory(path)?;
    let lock = profile_file(&path.join("profile.lock"))?;
    lock.try_lock().context("profile is already in use")?;
    let db = path.join("mesh.db");
    profile_file(&db)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let mut conn = Connection::open_with_flags(db, flags)?;
    conn.busy_timeout(Duration::from_secs(1))?;
    let cipher: String = conn
        .pragma_query_value(None, "cipher_version", |row| row.get(0))
        .context("SQLCipher is unavailable")?;
    ensure!(cipher.starts_with("4."), "unsupported SQLCipher version");
    conn.pragma_update(None, "key", password)
        .map_err(|_| anyhow::anyhow!("could not apply database key"))?;
    conn.pragma_update(None, "cipher_memory_security", "ON")?;
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
        .context("could not unlock profile")?;
    conn.execute_batch(
        "PRAGMA foreign_keys=ON; PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
         PRAGMA temp_store=MEMORY; PRAGMA cache_size=-4096; PRAGMA secure_delete=ON;
         PRAGMA trusted_schema=OFF;",
    )?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    ensure!(version == 0 || version == 1, "unsupported database version");
    let page_size = sqlite_number(conn.pragma_query_value(None, "page_size", |row| row.get(0))?)?;
    ensure!(
        (512..=65_536).contains(&page_size),
        "invalid database page size"
    );
    let page_cap = u64::from(limits.database_mib) * 1024 * 1024 / page_size;
    let cap =
        sqlite_number(
            conn.pragma_update_and_check(None, "max_page_count", page_cap, |row| row.get(0))?,
        )?;
    ensure!(
        cap == page_cap,
        "existing profile exceeds configured disk cap"
    );
    if version == 0 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA)?;
        tx.commit()?;
    }
    crate::mls::migrate(&mut conn)?;
    Ok((conn, lock))
}

fn sqlite_number(value: Value) -> Result<u64> {
    match value {
        Value::Integer(value) => Ok(value.try_into()?),
        Value::Text(value) => Ok(value.parse()?),
        _ => anyhow::bail!("invalid SQLite numeric setting"),
    }
}
