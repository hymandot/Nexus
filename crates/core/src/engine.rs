mod groups;

use std::{fs::File, path::Path};

use anyhow::{Context, Result, ensure};
use libp2p_identity::Keypair;
use openmls::prelude::{MlsGroup, ProcessedMessageContent};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider as _;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use tls_codec::Serialize as _;
use zeroize::Zeroizing;

use crate::{
    ContactCard, Id, Limits, Prekey,
    files::{self, Manifest},
    identity::blob,
    mls::{self, Provider},
    random, store,
    wire::{Frame, Kind, MAX_FRAME, MAX_TTL},
};

const MAX_CONTACTS: i64 = 512;
const MAX_NEIGHBORS: i64 = 32;
const MAX_TEXT: usize = 16 * 1024;
const CONTROL_RESERVE: u64 = 64;
const CONTROL_BYTES: u64 = 1024 * 1024;
const REQUEST_LIFETIME: u64 = 7 * store::DAY;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Custody {
    Stored = 1,
    Rejected = 2,
    Busy = 3,
}

impl TryFrom<u8> for Custody {
    type Error = anyhow::Error;

    fn try_from(code: u8) -> Result<Self> {
        match code {
            1 => Ok(Self::Stored),
            2 => Ok(Self::Rejected),
            3 => Ok(Self::Busy),
            _ => anyhow::bail!("invalid custody response"),
        }
    }
}

pub struct Outgoing {
    pub id: Id,
    pub kind: Kind,
    pub hops: u8,
    pub bytes: Vec<u8>,
}

#[derive(Serialize)]
pub struct ContactView {
    pub id: String,
    pub alias: String,
    pub fingerprint: Option<String>,
    pub approved_neighbor: bool,
    pub address: Option<String>,
}

#[derive(Serialize)]
pub struct MessageView {
    pub cursor: i64,
    pub id: String,
    pub conversation: String,
    pub group: bool,
    pub origin: String,
    pub text: String,
    pub created: u64,
    pub status: &'static str,
    pub delivered: u64,
    pub recipients: u64,
}

#[derive(Serialize)]
pub struct Diagnostics {
    pub queued_frames: u64,
    pub queued_bytes: u64,
    pub replay_rows: u64,
    pub approved_neighbors: u64,
    pub stored_messages: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Bootstrap {
    Request {
        token: Id,
    },
    Package(Box<Prekey>),
    Welcome {
        token: Id,
        group: Id,
        #[serde(with = "blob")]
        message: Vec<u8>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Content {
    Text {
        id: Id,
        text: String,
    },
    Invite {
        id: Id,
        token: Id,
        title: String,
    },
    InviteKey(Box<Prekey>),
    Join {
        id: Id,
        token: Id,
        #[serde(with = "blob")]
        welcome: Vec<u8>,
    },
    CatchUp {
        id: Id,
        from: u64,
    },
    Recovery {
        id: Id,
    },
    Offer(Box<Manifest>),
    FileAccept {
        id: Id,
    },
    FileComplete {
        id: Id,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Applied {
    Yes,
    Later,
}

pub struct Node {
    pub(crate) db: Connection,
    pub(crate) key: Keypair,
    pub(crate) signer: SignatureKeyPair,
    pub(crate) card: ContactCard,
    pub(crate) limits: Limits,
    _lock: File,
}

pub(crate) struct Engine<'a> {
    pub(crate) db: &'a Connection,
    pub(crate) provider: Provider<'a>,
    pub(crate) key: &'a Keypair,
    pub(crate) signer: &'a SignatureKeyPair,
    pub(crate) card: &'a ContactCard,
    pub(crate) limits: Limits,
    pub(crate) now: u64,
}

#[derive(Debug)]
pub(crate) struct QueueFull;

impl std::fmt::Display for QueueFull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("persistent queue is full")
    }
}

impl std::error::Error for QueueFull {}

pub(crate) fn id_column(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Id> {
    row.get(index)
}

pub(crate) fn is_busy(error: &anyhow::Error) -> bool {
    error.is::<QueueFull>()
        || error.chain().any(|cause| {
            use rusqlite::ErrorCode::{DatabaseBusy, DatabaseLocked, DiskFull};
            cause
                .downcast_ref::<rusqlite::Error>()
                .is_some_and(|error| {
                    matches!(
                        error.sqlite_error_code(),
                        Some(DatabaseBusy | DatabaseLocked | DiskFull)
                    )
                })
        })
}

impl Node {
    pub fn open(path: &Path, password: &str, limits: Limits) -> Result<Self> {
        let limits = limits.validate()?;
        let (mut db, lock) = store::open(path, password, limits)?;
        let stored = db
            .query_row(
                "SELECT root_key,mls_key FROM identity WHERE one=1",
                [],
                |row| {
                    Ok((
                        Zeroizing::new(row.get::<_, Vec<u8>>(0)?),
                        Zeroizing::new(row.get::<_, Vec<u8>>(1)?),
                    ))
                },
            )
            .optional()?;
        let (key, signer) = match stored {
            Some((key, signer)) => (
                Keypair::from_protobuf_encoding(&key)?,
                serde_json::from_slice(&signer)?,
            ),
            None => {
                let key = Keypair::generate_ed25519();
                let signer = SignatureKeyPair::new(mls::SUITE.signature_algorithm())?;
                let secret_key = Zeroizing::new(key.to_protobuf_encoding()?);
                let secret_signer = Zeroizing::new(serde_json::to_vec(&signer)?);
                let tx = db.transaction()?;
                tx.execute(
                    "INSERT INTO identity VALUES(1,?1,?2)",
                    params![&*secret_key, &*secret_signer],
                )?;
                tx.commit()?;
                (key, signer)
            }
        };
        let card = ContactCard::new(&key, signer.public().try_into()?)?;
        Ok(Self {
            db,
            key,
            signer,
            card,
            limits,
            _lock: lock,
        })
    }

    pub fn id(&self) -> Id {
        self.card.root
    }

    pub fn transport_key(&self) -> Keypair {
        self.key.clone()
    }

    pub fn card(&self) -> ContactCard {
        self.card.clone()
    }

    pub(crate) fn write<T>(
        &mut self,
        now: u64,
        op: impl FnOnce(&Engine<'_>) -> Result<T>,
    ) -> Result<T> {
        let tx = self.db.transaction()?;
        let engine = Engine {
            db: &tx,
            provider: Provider::new(&tx),
            key: &self.key,
            signer: &self.signer,
            card: &self.card,
            limits: self.limits,
            now,
        };
        let value = op(&engine)?;
        tx.commit()?;
        Ok(value)
    }

    pub fn pin_contact(&mut self, card: ContactCard, fingerprint: Id, alias: &str) -> Result<()> {
        card.verify()?;
        ensure!(
            card.fingerprint() == fingerprint,
            "contact fingerprint mismatch"
        );
        ensure!(
            card.root != self.id() && alias.len() <= 80,
            "invalid local contact"
        );
        self.write(0, |engine| {
            if let Some(existing) = engine.contact(card.root)? {
                ensure!(
                    existing == card,
                    "contact key changed, provision a new identity"
                );
            }
            engine.check_contact_cap(card.root)?;
            engine.db.execute(
                "INSERT INTO contacts(id,card,alias) VALUES(?1,?2,?3)
                 ON CONFLICT(id) DO UPDATE SET card=excluded.card,alias=excluded.alias",
                params![card.root, serde_json::to_vec(&card)?, alias],
            )?;
            Ok(())
        })
    }

    pub fn approve_neighbor(&mut self, id: Id, address: Option<&str>) -> Result<()> {
        crate::wire::public(id)?;
        ensure!(
            id != self.id() && address.is_none_or(|address| address.len() <= 256),
            "invalid neighbor"
        );
        self.write(0, |engine| {
            engine.check_contact_cap(id)?;
            let count: i64 = engine.db.query_row(
                "SELECT count(*) FROM contacts WHERE neighbor=1 AND id<>?1",
                [id],
                |row| row.get(0),
            )?;
            ensure!(count < MAX_NEIGHBORS, "approved neighbor limit");
            engine.db.execute(
                "INSERT INTO contacts(id,neighbor,address) VALUES(?1,1,?2)
                 ON CONFLICT(id) DO UPDATE SET neighbor=1,address=excluded.address",
                params![id, address],
            )?;
            Ok(())
        })
    }

    pub fn unpin_contact(&mut self, id: Id, now: u64) -> Result<()> {
        self.write(now, |engine| {
            engine.require_contact(id)?;
            let mut query = engine.db.prepare("SELECT id FROM sessions WHERE peer=?1")?;
            let sessions = query.query_map([id], |row| id_column(row, 0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for session in sessions {
                if let Some(mut state) = mls::load(&engine.provider, session)? {
                    state.delete(engine.provider.storage())?;
                }
            }
            let mut query = engine.db.prepare("SELECT key_ref FROM prekeys WHERE peer=?1 AND local=1")?;
            let refs = query.query_map([id], |row| row.get::<_, Vec<u8>>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for key_ref in refs {
                mls::delete_package(&engine.provider, &key_ref)?;
            }
            engine.db.execute("DELETE FROM sessions WHERE peer=?1", [id])?;
            engine.db.execute("DELETE FROM requests WHERE peer=?1", [id])?;
            engine.db.execute("DELETE FROM pending_control WHERE peer=?1", [id])?;
            engine.db.execute("DELETE FROM prekeys WHERE peer=?1", [id])?;
            engine.db.execute("DELETE FROM invitations WHERE peer=?1", [id])?;
            engine.db.execute("UPDATE mesh_groups SET active=0,recovery=1 WHERE owner=?1", [id])?;
            engine.db.execute("UPDATE messages SET pending=0,expires=min(expires,?2) WHERE conversation=?1 AND is_group=0 AND pending=1", params![id, now])?;
            engine.db.execute("UPDATE transfers SET state=3,key=NULL WHERE (conversation=?1 OR conversation IN (SELECT id FROM mesh_groups WHERE owner=?1)) AND state IN (0,1,4)", [id])?;
            engine.db.execute("UPDATE frames SET raw=NULL,terminal=-1,pending=0 WHERE (origin=?1 AND dest=?2) OR (origin=?2 AND dest=?1)", params![id, engine.card.root])?;
            engine.db.execute("UPDATE contacts SET card=NULL,alias='' WHERE id=?1", [id])?;
            engine.db.execute("DELETE FROM contacts WHERE id=?1 AND neighbor=0", [id])?;
            Ok(())
        })
    }

    pub fn remove_neighbor(&mut self, id: Id) -> Result<()> {
        self.db.execute(
            "UPDATE contacts SET neighbor=0,address=NULL WHERE id=?1",
            [id],
        )?;
        self.db
            .execute("DELETE FROM contacts WHERE id=?1 AND card IS NULL", [id])?;
        Ok(())
    }

    pub fn neighbors(&self) -> Result<Vec<(Id, Option<String>)>> {
        let mut query = self
            .db
            .prepare("SELECT id,address FROM contacts WHERE neighbor=1 ORDER BY rowid")?;
        Ok(query
            .query_map([], |row| Ok((id_column(row, 0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn contacts(&self) -> Result<Vec<ContactView>> {
        let mut query = self
            .db
            .prepare("SELECT id,alias,card,neighbor,address FROM contacts ORDER BY rowid")?;
        let mut rows = query.query([])?;
        let mut contacts = Vec::new();
        while let Some(row) = rows.next()? {
            let card: Option<Vec<u8>> = row.get(2)?;
            let fingerprint = card
                .map(|bytes| -> Result<_> {
                    let card: ContactCard = serde_json::from_slice(&bytes)?;
                    Ok(hex::encode(card.fingerprint()))
                })
                .transpose()?;
            contacts.push(ContactView {
                id: hex::encode(id_column(row, 0)?),
                alias: row.get(1)?,
                fingerprint,
                approved_neighbor: row.get(3)?,
                address: row.get(4)?,
            });
        }
        Ok(contacts)
    }

    pub fn export_prekey(&mut self, peer: Id, now: u64) -> Result<Prekey> {
        self.write(now, |engine| engine.issue(peer, None, None))
    }

    pub fn import_prekey(&mut self, prekey: &Prekey, now: u64) -> Result<()> {
        ensure!(
            prekey.scope.is_none(),
            "a group package requires an invitation"
        );
        self.write(now, |engine| engine.save_package(prekey))
    }

    pub fn send_text(&mut self, dest: Id, group: bool, text: &str, now: u64) -> Result<Id> {
        validate_text(text)?;
        self.write(now, |engine| {
            if group {
                engine.require_group(dest)?;
            } else {
                engine.require_contact(dest)?;
            }
            let id = random()?;
            let expires = now.saturating_add(engine.limits.ttl_ms);
            let pending_count: u64 = engine.db.query_row(
                "SELECT count(*) FROM messages WHERE pending=1 AND expires>?1",
                [now], |row| row.get(0),
            )?;
            ensure!(pending_count < engine.limits.queue_rows / 4, "message queue is full");
            engine.db.execute(
                "INSERT INTO messages(id,conversation,is_group,origin,text,created,expires,direction,pending)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,1,1)",
                params![id, dest, group, engine.card.root, text, now, expires],
            )?;
            engine.flush_text(id, dest, group, text, expires)?;
            Ok(id)
        })
    }

    pub fn receive(&mut self, neighbor: Id, bytes: &[u8], now: u64) -> Result<Custody> {
        let Ok(frame) = Frame::decode(bytes, now) else {
            return Ok(Custody::Rejected);
        };
        if frame.hops == 0 || (frame.origin == neighbor) != (frame.hops == 1) {
            return Ok(Custody::Rejected);
        }
        let result = self.write(now, |engine| engine.receive(neighbor, frame));
        match result {
            Err(ref error) if is_busy(error) => Ok(Custody::Busy),
            other => other,
        }
    }

    pub fn next_for(&mut self, neighbor: Id, now: u64, limit: usize) -> Result<Vec<Outgoing>> {
        self.write(now, |engine| engine.next_for(neighbor, limit.min(8)))
    }

    pub fn custody(&mut self, neighbor: Id, id: Id, hops: u8, status: Custody) -> Result<()> {
        if status != Custody::Busy {
            self.db.execute(
                "UPDATE attempts SET acked=min(acked,?3) WHERE frame=?1 AND peer=?2",
                params![id, neighbor, hops],
            )?;
        }
        Ok(())
    }

    pub fn reconnect(&mut self, neighbor: Id) -> Result<()> {
        self.db.execute(
            "UPDATE attempts SET next_attempt=0 WHERE peer=?1",
            [neighbor],
        )?;
        Ok(())
    }

    pub fn tick(&mut self, now: u64) -> Result<()> {
        self.write(now, |engine| engine.maintenance())?;
        let pending: Vec<(Id, Vec<u8>)> = {
            let mut query = self.db.prepare(
                "SELECT id,raw FROM frames WHERE pending=1 AND next_attempt<=?1 AND expires>?1
                 ORDER BY next_attempt,seq LIMIT 16",
            )?;
            query
                .query_map([now], |row| Ok((id_column(row, 0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        for (id, raw) in pending {
            let result = self.write(now, |engine| {
                let frame = Frame::decode(&raw, now)?;
                engine.apply(id, &frame)?;
                Ok(())
            });
            if let Err(error) = result
                && !is_busy(&error)
            {
                return Err(error);
            }
        }
        let drafts: Vec<_> = {
            let mut query = self.db.prepare(
                "SELECT id,conversation,is_group,text,expires FROM messages
                 WHERE pending=1 AND expires>?1 AND
                   (is_group=1 OR EXISTS(SELECT 1 FROM sessions WHERE peer=conversation) OR
                    EXISTS(SELECT 1 FROM prekeys WHERE peer=conversation AND scope IS NULL AND local=0 AND expires>?1) OR
                    NOT EXISTS(SELECT 1 FROM requests WHERE peer=conversation AND expires>?1))
                 ORDER BY seq LIMIT 16",
            )?;
            query
                .query_map([now], |row| {
                    Ok((
                        id_column(row, 0)?,
                        id_column(row, 1)?,
                        row.get::<_, bool>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, u64>(4)?,
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?
        };
        for (id, dest, group, text, expires) in drafts {
            let result = self.write(now, |engine| {
                engine.flush_text(id, dest, group, &text, expires)
            });
            if let Err(error) = result
                && !is_busy(&error)
            {
                return Err(error);
            }
        }
        self.flush_controls(now)?;
        self.pump_files(now)
    }

    fn flush_controls(&mut self, now: u64) -> Result<()> {
        let pending = {
            let mut query = self.db.prepare(
                "SELECT seq,peer,content,expires FROM pending_control
                 WHERE expires>?1 AND
                  (EXISTS(SELECT 1 FROM sessions WHERE peer=pending_control.peer) OR
                   EXISTS(SELECT 1 FROM prekeys WHERE peer=pending_control.peer AND scope IS NULL AND local=0 AND expires>?1) OR
                   NOT EXISTS(SELECT 1 FROM requests WHERE peer=pending_control.peer AND expires>?1))
                 ORDER BY seq LIMIT 16",
            )?;
            query
                .query_map([now], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        id_column(row, 1)?,
                        Zeroizing::new(row.get::<_, Vec<u8>>(2)?),
                        row.get::<_, u64>(3)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        for (seq, peer, payload, expires) in pending {
            let result = self.write(now, |engine| {
                if let Some(mut group) = engine.direct(peer, true)? {
                    let content = serde_json::from_slice(&payload)?;
                    engine.send_payload(&mut group, &[peer], &content, expires)?;
                    engine
                        .db
                        .execute("DELETE FROM pending_control WHERE seq=?1", [seq])?;
                }
                Ok(())
            });
            if let Err(error) = result
                && !is_busy(&error)
            {
                return Err(error);
            }
        }
        Ok(())
    }

    pub fn has_frame(&self, id: Id) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM frames WHERE id=?1 AND raw IS NOT NULL)",
            [id],
            |row| row.get(0),
        )?)
    }

    pub fn delivery_queued_at(&self, id: Id) -> Result<Option<(Id, u64)>> {
        Ok(self
            .db
            .query_row(
                "SELECT d.envelope,m.created FROM deliveries d JOIN messages m ON m.id=d.message
             WHERE m.id=?1 ORDER BY d.dest LIMIT 1",
                [id],
                |row| Ok((id_column(row, 0)?, row.get(1)?)),
            )
            .optional()?)
    }

    pub fn receipt_waiting(&self, id: Id) -> Result<bool> {
        let mut query = self
            .db
            .prepare("SELECT raw FROM frames WHERE kind=3 AND raw IS NOT NULL")?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let raw: Vec<u8> = row.get(0)?;
            if raw.get(166..) == Some(id.as_slice()) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn delivered_at(&self, id: Id) -> Result<Option<u64>> {
        Ok(self.db.query_row(
            "SELECT CASE WHEN count(*)=count(delivered) THEN max(delivered) END FROM deliveries WHERE message=?1",
            [id],
            |row| row.get(0),
        )?)
    }

    pub fn inbox_count(&self, id: Id) -> Result<u64> {
        Ok(self.db.query_row(
            "SELECT count(*) FROM messages WHERE id=?1 AND direction=0",
            [id],
            |row| row.get(0),
        )?)
    }

    pub fn messages(
        &self,
        conversation: Option<Id>,
        before: Option<i64>,
        limit: u16,
        now: u64,
    ) -> Result<Vec<MessageView>> {
        let mut query = self.db.prepare(
            "SELECT m.seq,m.id,m.conversation,m.is_group,m.origin,m.text,m.created,m.expires,m.direction,
                 (SELECT count(*) FROM deliveries WHERE message=m.id),
                 (SELECT count(*) FROM deliveries WHERE message=m.id AND delivered IS NOT NULL)
             FROM messages m WHERE (?1 IS NULL OR m.conversation=?1) AND m.seq<?2 ORDER BY m.seq DESC LIMIT ?3",
        )?;
        Ok(query
            .query_map(
                params![
                    conversation,
                    before.unwrap_or(i64::MAX),
                    limit.clamp(1, 100)
                ],
                |row| {
                    let recipients: u64 = row.get(9)?;
                    let delivered: u64 = row.get(10)?;
                    let status = if row.get::<_, i64>(8)? == 0 {
                        "received"
                    } else if recipients > 0 && delivered == recipients {
                        "delivered"
                    } else if row.get::<_, u64>(7)? <= now {
                        "expired"
                    } else if delivered > 0 {
                        "partial"
                    } else {
                        "queued"
                    };
                    Ok(MessageView {
                        cursor: row.get(0)?,
                        id: hex::encode(id_column(row, 1)?),
                        conversation: hex::encode(id_column(row, 2)?),
                        group: row.get(3)?,
                        origin: hex::encode(id_column(row, 4)?),
                        text: row.get(5)?,
                        created: row.get(6)?,
                        status,
                        delivered,
                        recipients,
                    })
                },
            )?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn diagnostics(&self) -> Result<Diagnostics> {
        Ok(self.db.query_row(
            "SELECT count(raw),coalesce(sum(length(raw)),0),count(*),
             (SELECT count(*) FROM contacts WHERE neighbor=1),(SELECT count(*) FROM messages) FROM frames",
            [], |row| Ok(Diagnostics { queued_frames: row.get(0)?, queued_bytes: row.get(1)?,
                replay_rows: row.get(2)?, approved_neighbors: row.get(3)?, stored_messages: row.get(4)? }),
        )?)
    }
}

fn validate_text(text: &str) -> Result<()> {
    ensure!(
        !text.trim().is_empty() && text.len() <= MAX_TEXT,
        "message must contain 1 to 16384 bytes"
    );
    Ok(())
}

impl Engine<'_> {
    fn check_contact_cap(&self, id: Id) -> Result<()> {
        let count: i64 =
            self.db
                .query_row("SELECT count(*) FROM contacts WHERE id<>?1", [id], |row| {
                    row.get(0)
                })?;
        ensure!(count < MAX_CONTACTS, "contact limit");
        Ok(())
    }

    pub(crate) fn contact(&self, id: Id) -> Result<Option<ContactCard>> {
        let data: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT card FROM contacts WHERE id=?1 AND card IS NOT NULL",
                [id],
                |row| row.get(0),
            )
            .optional()?;
        data.map(|bytes| serde_json::from_slice(&bytes).map_err(Into::into))
            .transpose()
    }

    pub(crate) fn require_contact(&self, id: Id) -> Result<ContactCard> {
        self.contact(id)?
            .context("identity is not a verified contact")
    }

    fn approved(&self, id: Id) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM contacts WHERE id=?1 AND neighbor=1)",
            [id],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn enqueue(
        &self,
        destination: Id,
        kind: Kind,
        payload: Vec<u8>,
        expires: u64,
    ) -> Result<Id> {
        let frame = Frame::new(
            self.key,
            destination,
            self.now,
            expires,
            self.limits.hops,
            kind,
            payload,
        )?;
        let id = frame.id();
        self.insert(id, &frame, None)?;
        Ok(id)
    }

    fn insert(&self, id: Id, frame: &Frame, ingress: Option<Id>) -> Result<()> {
        let size = frame.payload.len() as u64 + 166;
        let control = matches!(frame.kind, Kind::Receipt | Kind::Bootstrap | Kind::Commit);
        let (rows, bytes): (u64, u64) = self.db.query_row(
            "SELECT count(*),coalesce(sum(length(raw)),0) FROM frames",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let reserve = if control { CONTROL_RESERVE } else { 0 };
        let byte_reserve = if control { CONTROL_BYTES } else { 0 };
        if rows >= self.limits.queue_rows + reserve
            || bytes.saturating_add(size) > self.limits.relay_bytes + byte_reserve
        {
            return Err(QueueFull.into());
        }
        if let Some(peer) = ingress {
            let (rows, bytes): (u64, u64) = self.db.query_row(
                "SELECT count(*),coalesce(sum(length(raw)),0) FROM frames WHERE ingress=?1",
                [peer],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            if rows >= self.limits.queue_rows / 2 + reserve
                || bytes.saturating_add(size) > self.limits.neighbor_bytes + byte_reserve
            {
                return Err(QueueFull.into());
            }
        }
        self.db.execute(
            "INSERT INTO frames(id,origin,dest,expires,hops,max_hops,ingress,via,kind,raw,pending)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?7,?8,?9,?10)",
            params![
                id,
                frame.origin,
                frame.destination,
                frame.expires,
                frame.hops,
                frame.max_hops,
                ingress,
                frame.kind as u8,
                frame.stored_bytes(),
                frame.destination == self.card.root
            ],
        )?;
        Ok(())
    }

    fn receive(&self, neighbor: Id, frame: Frame) -> Result<Custody> {
        if !self.approved(neighbor)? || frame.origin == self.card.root {
            return Ok(Custody::Rejected);
        }
        if frame.destination == self.card.root
            && frame.kind == Kind::Bootstrap
            && self.contact(frame.origin)?.is_none()
        {
            return Ok(Custody::Rejected);
        }
        let id = frame.id();
        if let Some((hops, terminal, receipt)) = self
            .db
            .query_row(
                "SELECT hops,terminal,receipt FROM frames WHERE id=?1",
                [id],
                |row| {
                    Ok((
                        row.get::<_, u8>(0)?,
                        row.get::<_, i8>(1)?,
                        row.get::<_, Option<Id>>(2)?,
                    ))
                },
            )
            .optional()?
        {
            if terminal < 0 {
                return Ok(Custody::Rejected);
            }
            if terminal == 0 && frame.hops < hops {
                self.db.execute(
                    "UPDATE frames SET hops=?2,raw=?3,via=?4 WHERE id=?1 AND raw IS NOT NULL",
                    params![id, frame.hops, frame.stored_bytes(), neighbor],
                )?;
            }
            if let Some(receipt) = receipt {
                self.db.execute(
                    "UPDATE attempts SET acked=255,next_attempt=0 WHERE frame=?1",
                    [receipt],
                )?;
            }
            return Ok(Custody::Stored);
        }
        self.insert(id, &frame, Some(neighbor))?;
        if frame.kind == Kind::Receipt {
            let Ok(original) = Id::try_from(frame.payload.as_slice()) else {
                self.finish(id, -1, None)?;
                return Ok(Custody::Rejected);
            };
            self.db.execute(
                "UPDATE frames SET raw=NULL,pending=0,terminal=1
                 WHERE id=?1 AND origin=?2 AND dest=?3 AND kind<>3",
                params![original, frame.destination, frame.origin],
            )?;
            if frame.destination == self.card.root {
                self.db.execute(
                    "UPDATE deliveries SET delivered=coalesce(delivered,?3) WHERE envelope=?1 AND dest=?2",
                    params![original, frame.origin, self.now],
                )?;
                self.db.execute(
                    "UPDATE file_sent SET received=1 WHERE envelope=?1 AND peer=?2",
                    params![original, frame.origin],
                )?;
                self.finish(id, 1, None)?;
            }
            return Ok(Custody::Stored);
        }
        if frame.destination == self.card.root {
            return self.apply(id, &frame);
        }
        Ok(Custody::Stored)
    }

    fn finish(&self, id: Id, terminal: i8, receipt: Option<Id>) -> Result<()> {
        self.db.execute(
            "UPDATE frames SET raw=NULL,pending=0,terminal=?2,receipt=?3 WHERE id=?1",
            params![id, terminal, receipt],
        )?;
        Ok(())
    }

    fn apply(&self, id: Id, frame: &Frame) -> Result<Custody> {
        self.db.execute_batch("SAVEPOINT endpoint")?;
        let applied = self.endpoint(frame);
        match applied {
            Ok(Applied::Yes) => {
                let expires = frame.expires.min(self.now.saturating_add(MAX_TTL));
                let receipt = self.enqueue(frame.origin, Kind::Receipt, id.to_vec(), expires)?;
                self.finish(id, 1, Some(receipt))?;
                self.db.execute_batch("RELEASE endpoint")?;
                Ok(Custody::Stored)
            }
            Ok(Applied::Later) => {
                self.db.execute_batch("RELEASE endpoint")?;
                self.db.execute(
                    "UPDATE frames SET next_attempt=?2 WHERE id=?1",
                    params![id, self.now.saturating_add(1_000)],
                )?;
                Ok(Custody::Stored)
            }
            Err(error) => {
                self.db
                    .execute_batch("ROLLBACK TO endpoint; RELEASE endpoint")?;
                if is_busy(&error) || error.is::<rusqlite::Error>() {
                    return Err(error);
                }
                self.finish(id, -1, None)?;
                Ok(Custody::Rejected)
            }
        }
    }

    fn endpoint(&self, frame: &Frame) -> Result<Applied> {
        match frame.kind {
            Kind::Bootstrap => {
                self.bootstrap(frame.origin, serde_json::from_slice(&frame.payload)?)?;
                Ok(Applied::Yes)
            }
            Kind::Mls | Kind::Commit => self.process_mls(frame),
            Kind::Chunk => files::receive_chunk(self, frame),
            Kind::Receipt => anyhow::bail!("receipt is handled by the relay"),
        }
    }

    fn next_for(&self, neighbor: Id, limit: usize) -> Result<Vec<Outgoing>> {
        if limit == 0 || !self.approved(neighbor)? {
            return Ok(Vec::new());
        }
        let mut query = self.db.prepare(
            "SELECT f.id,f.raw,f.hops,coalesce(a.tries,0) FROM frames f
             LEFT JOIN attempts a ON a.frame=f.id AND a.peer=?1
             WHERE f.raw IS NOT NULL AND f.pending=0 AND f.expires>?2 AND f.hops<f.max_hops
               AND f.origin<>?1 AND (f.via IS NULL OR f.via<>?1)
               AND (a.acked IS NULL OR a.acked>f.hops+1)
               AND (a.next_attempt IS NULL OR a.next_attempt<=?2 OR a.hops>f.hops+1)
             ORDER BY CASE WHEN f.kind IN (0,3,4) THEN 0 ELSE 1 END, f.seq LIMIT ?3",
        )?;
        let mut rows = query.query(params![neighbor, self.now, limit])?;
        let mut result = Vec::new();
        while let Some(row) = rows.next()? {
            let id = id_column(row, 0)?;
            let raw: Vec<u8> = row.get(1)?;
            let hops = row.get::<_, u8>(2)? + 1;
            let tries: u32 = row.get(3)?;
            let frame = Frame::decode(&raw, self.now)?;
            if hops > frame.max_hops {
                continue;
            }
            let delay = 250_u64 << tries.min(7);
            self.db.execute(
                "INSERT INTO attempts(frame,peer,hops,acked,tries,next_attempt) VALUES(?1,?2,?3,255,1,?4)
                 ON CONFLICT(frame,peer) DO UPDATE SET tries=min(tries+1,8),hops=excluded.hops,next_attempt=excluded.next_attempt",
                params![id, neighbor, hops, self.now.saturating_add(delay)],
            )?;
            result.push(Outgoing {
                id,
                kind: frame.kind,
                hops,
                bytes: frame.forward(hops)?,
            });
            if result.len() >= limit {
                break;
            }
        }
        Ok(result)
    }

    fn maintenance(&self) -> Result<()> {
        self.db.execute(
            "DELETE FROM frames WHERE id IN (SELECT id FROM frames WHERE expires<=?1 LIMIT 64)",
            [self.now],
        )?;
        self.db
            .execute("DELETE FROM requests WHERE expires<=?1", [self.now])?;
        self.db
            .execute("DELETE FROM pending_control WHERE expires<=?1", [self.now])?;
        self.db
            .execute("DELETE FROM invitations WHERE expires<=?1", [self.now])?;
        self.db
            .execute("DELETE FROM commits WHERE expires<=?1", [self.now])?;
        let mut query = self
            .db
            .prepare("SELECT token,key_ref FROM prekeys WHERE expires<=?1 LIMIT 32")?;
        let expired = query
            .query_map([self.now], |row| {
                Ok((id_column(row, 0)?, row.get::<_, Option<Vec<u8>>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (token, key_ref) in expired {
            if let Some(key_ref) = key_ref {
                mls::delete_package(&self.provider, &key_ref)?;
            }
            self.db
                .execute("DELETE FROM prekeys WHERE token=?1", [token])?;
        }
        self.db.execute(
            "DELETE FROM messages WHERE seq IN (
             SELECT seq FROM messages m WHERE created<=?1 AND
             (direction=0 OR expires<=?2 OR (pending=0 AND
              EXISTS(SELECT 1 FROM deliveries WHERE message=m.id) AND
              NOT EXISTS(SELECT 1 FROM deliveries WHERE message=m.id AND delivered IS NULL)))
             LIMIT 64)",
            params![self.now.saturating_sub(self.limits.history_ms), self.now],
        )?;
        files::prune(self)
    }

    fn issue(&self, peer: Id, scope: Option<Id>, token: Option<Id>) -> Result<Prekey> {
        self.require_contact(peer)?;
        let existing: Option<(Vec<u8>, Vec<u8>, u64)> = self.db.query_row(
            "SELECT data,key_ref,expires FROM prekeys WHERE peer=?1 AND scope IS ?2 AND local=1",
            params![peer, scope], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional()?;
        if let Some((data, key_ref, expires)) = existing {
            let prekey: Prekey = serde_json::from_slice(&data)?;
            if expires > self.now && token.is_none_or(|token| token == prekey.token) {
                return Ok(prekey);
            }
            ensure!(
                expires <= self.now,
                "a different key package is already pending"
            );
            mls::delete_package(&self.provider, &key_ref)?;
            self.db
                .execute("DELETE FROM prekeys WHERE token=?1", [prekey.token])?;
        }
        let token = token.map_or_else(random, Ok)?;
        let expires = self.now.saturating_add(REQUEST_LIFETIME);
        let (package, key_ref) = mls::make_package(&self.provider, self.signer, self.card)?;
        let prekey = Prekey::new(self.key, peer, token, scope, expires, package)?;
        self.db.execute(
            "INSERT INTO prekeys(token,peer,scope,data,expires,local,key_ref) VALUES(?1,?2,?3,?4,?5,1,?6)",
            params![token, peer, scope, serde_json::to_vec(&prekey)?, expires, key_ref],
        )?;
        Ok(prekey)
    }

    fn save_package(&self, prekey: &Prekey) -> Result<()> {
        prekey.verify(self.card.root, self.now)?;
        let expected = self.require_contact(prekey.issuer)?;
        mls::verify_package(&self.provider, &prekey.package, &expected)?;
        self.db.execute(
            "DELETE FROM prekeys WHERE peer=?1 AND scope IS ?2 AND local=0",
            params![prekey.issuer, prekey.scope],
        )?;
        self.db.execute(
            "INSERT INTO prekeys(token,peer,scope,data,expires,local) VALUES(?1,?2,?3,?4,?5,0)",
            params![
                prekey.token,
                prekey.issuer,
                prekey.scope,
                serde_json::to_vec(prekey)?,
                prekey.expires
            ],
        )?;
        Ok(())
    }

    fn bootstrap(&self, peer: Id, bootstrap: Bootstrap) -> Result<()> {
        let card = self.require_contact(peer)?;
        match bootstrap {
            Bootstrap::Request { token } => {
                let prekey = self
                    .issue(peer, None, Some(token))
                    .or_else(|_| self.issue(peer, None, None))?;
                self.send_bootstrap(peer, &Bootstrap::Package(Box::new(prekey)))?;
            }
            Bootstrap::Package(prekey) => {
                ensure!(
                    prekey.issuer == peer && prekey.scope.is_none(),
                    "unexpected bootstrap package"
                );
                let requested: bool = self.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM requests WHERE peer=?1 AND expires>?2)",
                    params![peer, self.now],
                    |row| row.get(0),
                )?;
                ensure!(requested, "unsolicited key package");
                self.save_package(&prekey)?;
            }
            Bootstrap::Welcome {
                token,
                group,
                message,
            } => {
                let key_ref = self.issued_key_ref(peer, None, token)?;
                ensure!(
                    mls::load(&self.provider, group)?.is_none(),
                    "session already exists"
                );
                let group_state = mls::enter(&self.provider, &message, group, &key_ref, &card)?;
                mls::require_roster_member(&group_state, &card)?;
                mls::require_roster_member(&group_state, self.card)?;
                ensure!(
                    mls::roster(&group_state)?.len() == 2,
                    "invalid direct roster"
                );
                self.db.execute(
                    "INSERT INTO sessions VALUES(?1,?2,?2)",
                    params![group, peer],
                )?;
                self.db
                    .execute("DELETE FROM prekeys WHERE token=?1", [token])?;
            }
        }
        Ok(())
    }

    fn issued_key_ref(&self, peer: Id, scope: Option<Id>, token: Id) -> Result<Vec<u8>> {
        self.db.query_row(
            "SELECT key_ref FROM prekeys WHERE token=?1 AND peer=?2 AND scope IS ?3 AND local=1 AND expires>?4",
            params![token, peer, scope, self.now], |row| row.get(0),
        ).optional()?.context("missing one-time key package authorization")
    }

    fn send_bootstrap(&self, peer: Id, body: &Bootstrap) -> Result<()> {
        self.enqueue(
            peer,
            Kind::Bootstrap,
            serde_json::to_vec(body)?,
            self.now.saturating_add(self.limits.ttl_ms),
        )?;
        Ok(())
    }

    pub(crate) fn direct(&self, peer: Id, start: bool) -> Result<Option<MlsGroup>> {
        let card = self.require_contact(peer)?;
        let group: Option<Id> = self
            .db
            .query_row(
                "SELECT id FROM sessions WHERE peer=?1 ORDER BY initiator LIMIT 1",
                [peer],
                |row| id_column(row, 0),
            )
            .optional()?;
        if let Some(id) = group {
            return mls::load(&self.provider, id);
        }
        if !start {
            return Ok(None);
        }
        let bytes: Option<Vec<u8>> = self.db.query_row(
            "SELECT data FROM prekeys WHERE peer=?1 AND scope IS NULL AND local=0 AND expires>?2",
            params![peer, self.now], |row| row.get(0),
        ).optional()?;
        if let Some(bytes) = bytes {
            let prekey: Prekey = serde_json::from_slice(&bytes)?;
            prekey.verify(self.card.root, self.now)?;
            let package = mls::verify_package(&self.provider, &prekey.package, &card)?;
            let id = random()?;
            let mut group = mls::create(&self.provider, self.signer, self.card, id)?;
            let (_, welcome, _) = group.add_members(&self.provider, self.signer, &[package])?;
            group.merge_pending_commit(&self.provider)?;
            self.db.execute(
                "INSERT INTO sessions VALUES(?1,?2,?3)",
                params![id, peer, self.card.root],
            )?;
            self.send_bootstrap(
                peer,
                &Bootstrap::Welcome {
                    token: prekey.token,
                    group: id,
                    message: welcome.tls_serialize_detached()?,
                },
            )?;
            self.db
                .execute("DELETE FROM prekeys WHERE token=?1", [prekey.token])?;
            self.db
                .execute("DELETE FROM requests WHERE peer=?1", [peer])?;
            return Ok(Some(group));
        }
        let exists: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM requests WHERE peer=?1 AND expires>?2)",
            params![peer, self.now],
            |row| row.get(0),
        )?;
        if !exists {
            let token: Id = random()?;
            let expires = self.now.saturating_add(self.limits.ttl_ms);
            self.db.execute(
                "INSERT OR REPLACE INTO requests VALUES(?1,?2,?3)",
                params![peer, token, expires],
            )?;
            self.send_bootstrap(peer, &Bootstrap::Request { token })?;
        }
        Ok(None)
    }

    pub(crate) fn send_direct_control(&self, peer: Id, content: &Content) -> Result<()> {
        self.send_direct_control_until(peer, content, self.now.saturating_add(self.limits.ttl_ms))
    }

    pub(crate) fn send_direct_control_until(
        &self,
        peer: Id,
        content: &Content,
        expires: u64,
    ) -> Result<()> {
        if let Some(mut group) = self.direct(peer, true)? {
            self.send_payload(&mut group, &[peer], content, expires)?;
        } else {
            let count: u64 =
                self.db
                    .query_row("SELECT count(*) FROM pending_control", [], |row| row.get(0))?;
            if count >= CONTROL_RESERVE * 2 {
                return Err(QueueFull.into());
            }
            let bytes = Zeroizing::new(serde_json::to_vec(content)?);
            self.db.execute(
                "INSERT INTO pending_control(peer,content,expires) VALUES(?1,?2,?3)",
                params![peer, &*bytes, expires],
            )?;
        }
        Ok(())
    }

    pub(crate) fn send_payload(
        &self,
        group: &mut MlsGroup,
        recipients: &[Id],
        content: &Content,
        expires: u64,
    ) -> Result<Vec<(Id, Id)>> {
        let bytes = Zeroizing::new(serde_json::to_vec(content)?);
        ensure!(bytes.len() < MAX_FRAME - 4096, "oversize message content");
        let ciphertext = mls::ciphertext(&self.provider, self.signer, group, &bytes)?;
        recipients
            .iter()
            .map(|&peer| {
                Ok((
                    peer,
                    self.enqueue(peer, Kind::Mls, ciphertext.clone(), expires)?,
                ))
            })
            .collect()
    }

    fn flush_text(&self, id: Id, dest: Id, group: bool, text: &str, expires: u64) -> Result<()> {
        let (mut state, recipients) = if group {
            let Some(state) = self.active_group(dest)? else {
                self.db.execute(
                    "UPDATE messages SET pending=0,expires=?2 WHERE id=?1",
                    params![id, self.now],
                )?;
                return Ok(());
            };
            let recipients: Vec<Id> = mls::roster(&state)?
                .into_keys()
                .filter(|id| *id != self.card.root)
                .collect();
            ensure!(
                !recipients.is_empty(),
                "add a member before sending to the group"
            );
            (state, recipients)
        } else {
            let Some(state) = self.direct(dest, true)? else {
                return Ok(());
            };
            (state, vec![dest])
        };
        let deliveries = self.send_payload(
            &mut state,
            &recipients,
            &Content::Text {
                id,
                text: text.into(),
            },
            expires,
        )?;
        for (peer, envelope) in deliveries {
            self.db.execute(
                "INSERT INTO deliveries(message,dest,envelope) VALUES(?1,?2,?3)",
                params![id, peer, envelope],
            )?;
        }
        self.db
            .execute("UPDATE messages SET pending=0 WHERE id=?1", [id])?;
        Ok(())
    }

    fn process_mls(&self, frame: &Frame) -> Result<Applied> {
        let protocol = mls::protocol(&frame.payload)?;
        let group: Id = protocol.group_id().as_slice().try_into()?;
        let epoch = protocol.epoch().as_u64();
        let direct: Option<Id> = self
            .db
            .query_row("SELECT peer FROM sessions WHERE id=?1", [group], |row| {
                id_column(row, 0)
            })
            .optional()?;
        let group_meta = self.group_meta(group)?;
        let Some(mut state) = mls::load(&self.provider, group)? else {
            return Ok(Applied::Later);
        };
        ensure!(
            direct.is_some() || group_meta.is_some(),
            "unknown conversation"
        );
        if let Some(peer) = direct {
            ensure!(
                frame.origin == peer && frame.kind == Kind::Mls,
                "unexpected direct sender or control frame"
            );
        }
        if let Some(meta) = &group_meta {
            ensure!(meta.active, "group membership is inactive");
            if frame.kind == Kind::Commit {
                ensure!(meta.owner == frame.origin, "only the owner can commit");
                if epoch < state.epoch().as_u64() {
                    return Ok(Applied::Yes);
                }
            }
            if epoch > state.epoch().as_u64() {
                self.request_catchup(group, meta.owner, state.epoch().as_u64())?;
                return Ok(Applied::Later);
            }
        }
        let processed = state.process_message(&self.provider, protocol)?;
        let author = mls::card(processed.credential())?;
        ensure!(
            author.root == frame.origin,
            "envelope and encrypted sender differ"
        );
        if let Some(peer) = direct {
            ensure!(
                author == self.require_contact(peer)?,
                "direct identity changed"
            );
        }
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(content) if frame.kind == Kind::Mls => {
                let raw = Zeroizing::new(content.into_bytes());
                let content = serde_json::from_slice(&raw)?;
                self.process_content(group, epoch, direct, frame, content)
            }
            ProcessedMessageContent::StagedCommitMessage(commit) if frame.kind == Kind::Commit => {
                let meta = group_meta.context("missing group owner")?;
                if epoch != state.epoch().as_u64() {
                    anyhow::bail!("commit epoch mismatch");
                }
                let removed = commit.self_removed();
                state.merge_staged_commit(&self.provider, *commit)?;
                let roster = mls::roster(&state)?;
                ensure!(
                    roster
                        .get(&meta.owner)
                        .is_some_and(|(owner, _)| owner == &author),
                    "owner changed in commit"
                );
                self.db.execute(
                    "UPDATE mesh_groups SET active=?2,recovery=0 WHERE id=?1",
                    params![group, !removed && roster.contains_key(&self.card.root)],
                )?;
                self.db
                    .execute("DELETE FROM catchup WHERE id=?1", [group])?;
                files::cancel_previous(self, group, epoch.saturating_add(1))?;
                Ok(Applied::Yes)
            }
            _ => anyhow::bail!("unsupported MLS operation"),
        }
    }

    fn process_content(
        &self,
        group: Id,
        epoch: u64,
        direct: Option<Id>,
        frame: &Frame,
        body: Content,
    ) -> Result<Applied> {
        match body {
            Content::Text { id, text } => {
                validate_text(&text)?;
                let conversation = direct.unwrap_or(group);
                self.db.execute(
                    "INSERT INTO messages(id,conversation,is_group,origin,text,created,expires,direction)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,0)
                     ON CONFLICT(id) DO NOTHING",
                    params![id, conversation, direct.is_none(), frame.origin, text, frame.created, frame.expires],
                )?;
                let matches: bool = self.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM messages WHERE id=?1 AND origin=?2 AND conversation=?3 AND text=?4)",
                    params![id, frame.origin, conversation, text], |row| row.get(0),
                )?;
                ensure!(matches, "message ID already used");
            }
            Content::Offer(manifest) => {
                files::receive_offer(self, group, epoch, direct, frame, *manifest)?
            }
            Content::FileAccept { id } => {
                files::receive_accept(self, direct.unwrap_or(group), frame.origin, id)?
            }
            Content::FileComplete { id } => {
                files::receive_complete(self, direct.unwrap_or(group), frame.origin, id)?
            }
            other => self.group_control(
                direct.context("group management requires a direct session")?,
                other,
            )?,
        }
        Ok(Applied::Yes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_discards_mls_and_relay_changes_together() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut node = Node::open(
            &temp.path().join("profile"),
            "rollback-fixture-password",
            Limits::default(),
        )?;
        let now = 1_800_000_000_000;
        let group = random()?;
        let destination = random()?;
        let failed = node.write(now, |engine| -> Result<()> {
            mls::create(&engine.provider, engine.signer, engine.card, group)?;
            engine.enqueue(destination, Kind::Bootstrap, vec![1], now + 1000)?;
            anyhow::bail!("forced rollback")
        });
        assert!(failed.is_err());
        assert!(mls::load(&Provider::new(&node.db), group)?.is_none());
        assert_eq!(node.diagnostics()?.queued_frames, 0);
        Ok(())
    }
}
