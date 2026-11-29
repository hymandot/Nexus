use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use libsodium_rs::crypto_aead::xchacha20poly1305 as aead;
use openmls::prelude::MlsGroup;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    Id, Node,
    engine::{Applied, Content, Engine, id_column, is_busy},
    mls, random,
    wire::{Frame, Kind},
};

pub const CHUNK_BYTES: u64 = 32 * 1024;
const OFFERED: u8 = 0;
const RECEIVING: u8 = 1;
const COMPLETE: u8 = 2;
const CANCELLED: u8 = 3;
const SENDING: u8 = 4;
const WINDOW: u64 = 8;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    id: Id,
    name: String,
    size: u64,
    hash: Id,
    key: Id,
}

impl Drop for Manifest {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[derive(Serialize)]
pub struct TransferView {
    id: String,
    conversation: String,
    name: String,
    size: u64,
    state: &'static str,
    chunks: u64,
    recipients_complete: u64,
    recipients: u64,
}

struct Transfer {
    id: Id,
    conversation: Id,
    origin: Id,
    group: bool,
    epoch: u64,
    size: u64,
    hash: Id,
    key: Zeroizing<Id>,
    expires: u64,
    state: u8,
}

impl Transfer {
    fn load(engine: &Engine<'_>, id: Id) -> Result<Option<Self>> {
        Ok(engine.db.query_row(
            "SELECT conversation,origin,is_group,epoch,size,hash,key,expires,state FROM transfers WHERE id=?1",
            [id], |row| Ok(Self {
                id, conversation: id_column(row, 0)?, origin: id_column(row, 1)?,
                group: row.get(2)?, epoch: row.get(3)?, size: row.get(4)?,
                hash: id_column(row, 5)?,
                key: Zeroizing::new(row.get::<_, Option<Id>>(6)?.unwrap_or_default()),
                expires: row.get(7)?, state: row.get(8)?,
            }),
        ).optional()?)
    }

    fn aad(&self) -> Vec<u8> {
        [
            b"nexus/file/chunk/v1\0".as_slice(),
            &self.id,
            &self.origin,
            &self.hash,
            &self.size.to_be_bytes(),
        ]
        .concat()
    }

    fn expected_chunk(&self, index: u64) -> Result<usize> {
        ensure!(
            index < self.size.div_ceil(CHUNK_BYTES),
            "chunk index out of range"
        );
        Ok((self.size - index * CHUNK_BYTES).min(CHUNK_BYTES) as usize)
    }

    fn encode_chunk(&self, index: u64, bytes: &[u8]) -> Result<Vec<u8>> {
        libsodium_rs::ensure_init()?;
        let nonce_bytes = random::<24>()?;
        let nonce = aead::Nonce::from_bytes(nonce_bytes);
        let key = aead::Key::from_bytes(&*self.key)?;
        let body = Zeroizing::new([&index.to_be_bytes()[..], bytes].concat());
        let encrypted = aead::encrypt(&body, Some(&self.aad()), &nonce, &key)?;
        Ok([&self.id[..], &nonce_bytes, &encrypted].concat())
    }

    fn decode_chunk(&self, bytes: &[u8]) -> Result<(u64, Zeroizing<Vec<u8>>)> {
        libsodium_rs::ensure_init()?;
        let nonce = aead::Nonce::try_from_slice(&bytes[32..56])?;
        let key = aead::Key::from_bytes(&*self.key)?;
        let payload = Zeroizing::new(aead::decrypt(
            &bytes[56..],
            Some(&self.aad()),
            &nonce,
            &key,
        )?);
        ensure!(payload.len() >= 8, "invalid encrypted chunk");
        let index = u64::from_be_bytes(payload[..8].try_into()?);
        ensure!(
            payload.len() - 8 == self.expected_chunk(index)?,
            "wrong chunk length"
        );
        Ok((index, payload))
    }
}

impl Node {
    pub fn offer_file(
        &mut self,
        conversation: Id,
        group: bool,
        path: &Path,
        now: u64,
    ) -> Result<Id> {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .context("file name must be valid UTF-8")?;
        valid_name(name)?;
        let mut input = File::open(path)?;
        let metadata = input.metadata()?;
        ensure!(
            metadata.is_file() && metadata.len() <= self.limits.file_bytes,
            "file exceeds configured limit or is not regular"
        );
        self.write(now, |engine| {
            let mut group_state = group
                .then(|| session(engine, conversation, true))
                .transpose()?;
            let recipients: Vec<_> = if let Some(state) = &group_state {
                mls::roster(state)?
                    .into_keys()
                    .filter(|id| *id != engine.card.root)
                    .collect()
            } else {
                engine.require_contact(conversation)?;
                vec![conversation]
            };
            ensure!(!recipients.is_empty(), "file has no recipients");
            let size = metadata.len();
            reserve(engine, size)?;
            let id = random()?;
            let key: Zeroizing<Id> = Zeroizing::new(random()?);
            let expires = now.saturating_add(engine.limits.ttl_ms);
            engine.db.execute(
                "INSERT INTO transfers VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![
                    id,
                    conversation,
                    engine.card.root,
                    group,
                    group_state
                        .as_ref()
                        .map_or(0, |state| state.epoch().as_u64()),
                    name,
                    size,
                    [0_u8; 32],
                    &*key,
                    expires,
                    SENDING
                ],
            )?;
            let mut hash = Sha256::new();
            let mut buffer = Zeroizing::new(vec![0; CHUNK_BYTES as usize]);
            for index in 0..size.div_ceil(CHUNK_BYTES) {
                let count = (size - index * CHUNK_BYTES).min(CHUNK_BYTES) as usize;
                input.read_exact(&mut buffer[..count])?;
                hash.update(&buffer[..count]);
                engine.db.execute(
                    "INSERT INTO chunks VALUES(?1,?2,?3)",
                    params![id, index, &buffer[..count]],
                )?;
            }
            ensure!(
                input.read(&mut buffer[..1])? == 0,
                "file grew while reading"
            );
            let hash: Id = hash.finalize().into();
            engine.db.execute(
                "UPDATE transfers SET hash=?2 WHERE id=?1",
                params![id, hash],
            )?;
            for &peer in &recipients {
                engine.db.execute(
                    "INSERT INTO file_recipients(id,peer,state) VALUES(?1,?2,?3)",
                    params![id, peer, OFFERED],
                )?;
            }
            let manifest = Manifest {
                id,
                name: name.to_owned(),
                size,
                hash,
                key: *key,
            };
            let offer = Content::Offer(Box::new(manifest));
            if let Some(state) = &mut group_state {
                engine.send_payload(state, &recipients, &offer, expires)?;
            } else {
                engine.send_direct_control_until(conversation, &offer, expires)?;
            }
            Ok(id)
        })
    }

    pub fn accept_file(&mut self, id: Id, now: u64) -> Result<()> {
        self.write(now, |engine| {
            let transfer = Transfer::load(engine, id)?.context("unknown file offer")?;
            ensure!(
                transfer.state == OFFERED && transfer.expires > now,
                "file offer is unavailable"
            );
            let mut session = session(engine, transfer.conversation, transfer.group)?;
            ensure!(
                !transfer.group || session.epoch().as_u64() == transfer.epoch,
                "group advanced since the file offer"
            );
            engine.db.execute(
                "UPDATE transfers SET state=?2 WHERE id=?1",
                params![id, RECEIVING],
            )?;
            if transfer.size == 0 {
                complete(engine, &transfer)?;
            } else {
                engine.send_payload(
                    &mut session,
                    &[transfer.origin],
                    &Content::FileAccept { id },
                    transfer.expires,
                )?;
            }
            Ok(())
        })
    }

    pub fn cancel_file(&mut self, id: Id, now: u64) -> Result<()> {
        self.write(now, |engine| {
            let changed = engine.db.execute(
                "UPDATE transfers SET state=?2,key=NULL WHERE id=?1 AND state IN (0,1,4)",
                params![id, CANCELLED],
            )?;
            ensure!(changed == 1, "no active file transfer");
            cancel_frames(engine, id)?;
            engine.db.execute("DELETE FROM chunks WHERE id=?1", [id])?;
            Ok(())
        })
    }

    pub fn export_file(&self, id: Id, path: &Path) -> Result<()> {
        let (size, hash): (u64, Id) = self
            .db
            .query_row(
                "SELECT size,hash FROM transfers WHERE id=?1 AND state=?2",
                params![id, COMPLETE],
                |row| Ok((row.get(0)?, id_column(row, 1)?)),
            )
            .optional()?
            .context("no completed file for this ID")?;
        let dir = path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        let mut query = self
            .db
            .prepare("SELECT bytes FROM chunks WHERE id=?1 ORDER BY idx")?;
        let mut rows = query.query([id])?;
        let mut actual_hash = Sha256::new();
        let mut actual_size = 0;
        while let Some(row) = rows.next()? {
            let bytes = Zeroizing::new(row.get::<_, Vec<u8>>(0)?);
            actual_size += bytes.len() as u64;
            actual_hash.update(&*bytes);
            temp.write_all(&bytes)?;
        }
        ensure!(
            actual_size == size && Id::from(actual_hash.finalize()) == hash,
            "local file integrity check failed"
        );
        temp.as_file().sync_all()?;
        temp.persist_noclobber(path)?;
        File::open(dir)?.sync_all()?;
        Ok(())
    }

    pub fn transfers(&self) -> Result<Vec<TransferView>> {
        let mut query = self.db.prepare(
            "SELECT t.id,t.conversation,t.name,t.size,t.state,(SELECT count(*) FROM chunks WHERE id=t.id),
                 (SELECT count(*) FROM file_recipients WHERE id=t.id AND state=2),
                 (SELECT count(*) FROM file_recipients WHERE id=t.id)
             FROM transfers t ORDER BY t.rowid DESC LIMIT 100",
        )?;
        Ok(query
            .query_map([], |row| {
                Ok(TransferView {
                    id: hex::encode(id_column(row, 0)?),
                    conversation: hex::encode(id_column(row, 1)?),
                    name: row.get(2)?,
                    size: row.get(3)?,
                    state: match row.get::<_, u8>(4)? {
                        OFFERED => "offered",
                        RECEIVING => "receiving",
                        COMPLETE => "complete",
                        CANCELLED => "cancelled",
                        SENDING => "sending",
                        _ => "invalid",
                    },
                    chunks: row.get(5)?,
                    recipients_complete: row.get(6)?,
                    recipients: row.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn pump_files(&mut self, now: u64) -> Result<()> {
        let candidates = {
            let mut query = self.db.prepare(
                "SELECT r.id,r.peer FROM file_recipients r JOIN transfers t ON t.id=r.id
                 WHERE t.expires>?1 AND t.state=4 AND r.state=1 AND r.next_index*32768<t.size
                 AND (SELECT count(*) FROM file_sent f WHERE f.id=r.id AND f.peer=r.peer AND f.received=0)<8
                 ORDER BY r.rowid LIMIT 8",
            )?;
            query
                .query_map([now], |row| Ok((id_column(row, 0)?, id_column(row, 1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        for (id, peer) in candidates {
            let result = self.write(now, |engine| pump(engine, id, peer));
            if let Err(error) = result
                && !is_busy(&error)
            {
                return Err(error);
            }
        }
        Ok(())
    }
}

fn valid_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 240
            && name != "."
            && name != ".."
            && !name.contains(['/', '\\'])
            && !name.chars().any(char::is_control),
        "invalid file name"
    );
    Ok(())
}

fn reserve(engine: &Engine<'_>, size: u64) -> Result<()> {
    ensure!(
        size <= engine.limits.file_bytes,
        "file exceeds configured limit"
    );
    let (active, reserved, total): (u64, u64, u64) = engine.db.query_row(
        "SELECT count(*) FILTER (WHERE state IN (0,1,4)),
           coalesce(sum(size) FILTER (WHERE state<>3),0),count(*) FROM transfers",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    if active >= engine.limits.active_transfers
        || total >= 512
        || reserved.saturating_add(size) > 256 * 1024 * 1024
    {
        return Err(crate::engine::QueueFull.into());
    }
    Ok(())
}

fn session(engine: &Engine<'_>, conversation: Id, group: bool) -> Result<MlsGroup> {
    if group {
        engine
            .active_group(conversation)?
            .context("no active group")
    } else {
        engine
            .direct(conversation, false)?
            .context("establish an encrypted direct conversation first")
    }
}

pub(crate) fn receive_offer(
    engine: &Engine<'_>,
    group: Id,
    epoch: u64,
    direct: Option<Id>,
    frame: &Frame,
    manifest: Manifest,
) -> Result<()> {
    if direct.is_none() {
        let state = engine.active_group(group)?.context("inactive group")?;
        ensure!(
            state.epoch().as_u64() == epoch,
            "file offer is from a past membership epoch"
        );
    }
    valid_name(&manifest.name)?;
    reserve(engine, manifest.size)?;
    engine.db.execute(
        "INSERT INTO transfers VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![
            manifest.id,
            direct.unwrap_or(group),
            frame.origin,
            direct.is_none(),
            epoch,
            manifest.name,
            manifest.size,
            manifest.hash,
            manifest.key,
            frame.expires,
            OFFERED
        ],
    )?;
    Ok(())
}

pub(crate) fn receive_accept(
    engine: &Engine<'_>,
    conversation: Id,
    peer: Id,
    id: Id,
) -> Result<()> {
    let transfer = Transfer::load(engine, id)?.context("unknown file")?;
    ensure!(
        transfer.origin == engine.card.root
            && transfer.conversation == conversation
            && transfer.state == SENDING
            && transfer.expires > engine.now,
        "unauthorized file acceptance"
    );
    let changed = engine.db.execute(
        "UPDATE file_recipients SET state=1 WHERE id=?1 AND peer=?2 AND state IN (0,1)",
        params![id, peer],
    )?;
    ensure!(changed == 1, "unknown file recipient");
    Ok(())
}

pub(crate) fn receive_complete(
    engine: &Engine<'_>,
    conversation: Id,
    peer: Id,
    id: Id,
) -> Result<()> {
    let transfer = Transfer::load(engine, id)?.context("unknown file")?;
    ensure!(
        transfer.origin == engine.card.root
            && transfer.conversation == conversation
            && transfer.state == SENDING,
        "unauthorized file completion"
    );
    let changed = engine.db.execute(
        "UPDATE file_recipients SET state=2 WHERE id=?1 AND peer=?2 AND
         ((?3=0 AND state=0) OR (state=1 AND next_index*32768>=?3))",
        params![id, peer, transfer.size],
    )?;
    ensure!(
        changed == 1,
        "unknown file recipient or unfinished transfer"
    );
    let remaining: bool = engine.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM file_recipients WHERE id=?1 AND state<>2)",
        [id],
        |row| row.get(0),
    )?;
    if !remaining {
        engine.db.execute(
            "UPDATE transfers SET state=?2,key=NULL WHERE id=?1",
            params![id, COMPLETE],
        )?;
        cancel_frames(engine, id)?;
    }
    Ok(())
}

pub(crate) fn receive_chunk(engine: &Engine<'_>, frame: &Frame) -> Result<Applied> {
    ensure!(
        (80..=CHUNK_BYTES as usize + 80).contains(&frame.payload.len()),
        "invalid chunk length"
    );
    let id: Id = frame.payload[..32].try_into()?;
    let Some(transfer) = Transfer::load(engine, id)? else {
        return Ok(Applied::Later);
    };
    ensure!(
        transfer.origin == frame.origin && transfer.expires > engine.now,
        "wrong file sender or time"
    );
    if transfer.state == OFFERED {
        return Ok(Applied::Later);
    }
    ensure!(transfer.state == RECEIVING, "file is unavailable");
    let (index, payload) = transfer.decode_chunk(&frame.payload)?;
    engine.db.execute(
        "INSERT INTO chunks VALUES(?1,?2,?3) ON CONFLICT(id,idx) DO NOTHING",
        params![id, index, &payload[8..]],
    )?;
    let count: u64 =
        engine
            .db
            .query_row("SELECT count(*) FROM chunks WHERE id=?1", [id], |row| {
                row.get(0)
            })?;
    if count == transfer.size.div_ceil(CHUNK_BYTES) {
        complete(engine, &transfer)?;
    }
    Ok(Applied::Yes)
}

fn complete(engine: &Engine<'_>, transfer: &Transfer) -> Result<()> {
    let mut hash = Sha256::new();
    let mut query = engine
        .db
        .prepare("SELECT bytes FROM chunks WHERE id=?1 ORDER BY idx")?;
    let mut rows = query.query([transfer.id])?;
    while let Some(row) = rows.next()? {
        let bytes = Zeroizing::new(row.get::<_, Vec<u8>>(0)?);
        hash.update(&*bytes);
    }
    if Id::from(hash.finalize()) != transfer.hash {
        engine.db.execute(
            "UPDATE transfers SET state=?2,key=NULL WHERE id=?1",
            params![transfer.id, CANCELLED],
        )?;
        engine
            .db
            .execute("DELETE FROM chunks WHERE id=?1", [transfer.id])?;
        return Ok(());
    }
    let mut state = session(engine, transfer.conversation, transfer.group)?;
    ensure!(
        !transfer.group || state.epoch().as_u64() == transfer.epoch,
        "group advanced during transfer"
    );
    engine.send_payload(
        &mut state,
        &[transfer.origin],
        &Content::FileComplete { id: transfer.id },
        transfer.expires,
    )?;
    engine.db.execute(
        "UPDATE transfers SET state=?2,key=NULL WHERE id=?1",
        params![transfer.id, COMPLETE],
    )?;
    Ok(())
}

fn pump(engine: &Engine<'_>, id: Id, peer: Id) -> Result<()> {
    let transfer = Transfer::load(engine, id)?.context("transfer disappeared")?;
    let next: u64 = engine.db.query_row(
        "SELECT next_index FROM file_recipients WHERE id=?1 AND peer=?2 AND state=1",
        params![id, peer],
        |row| row.get(0),
    )?;
    let pending: u64 = engine.db.query_row(
        "SELECT count(*) FROM file_sent WHERE id=?1 AND peer=?2 AND received=0",
        params![id, peer],
        |row| row.get(0),
    )?;
    let count = (WINDOW.saturating_sub(pending))
        .min(transfer.size.div_ceil(CHUNK_BYTES).saturating_sub(next));
    for index in next..next + count {
        let bytes = Zeroizing::new(engine.db.query_row(
            "SELECT bytes FROM chunks WHERE id=?1 AND idx=?2",
            params![id, index],
            |row| row.get::<_, Vec<u8>>(0),
        )?);
        let payload = transfer.encode_chunk(index, &bytes)?;
        let envelope = engine.enqueue(peer, Kind::Chunk, payload, transfer.expires)?;
        engine.db.execute(
            "INSERT INTO file_sent(id,peer,idx,envelope) VALUES(?1,?2,?3,?4)",
            params![id, peer, index, envelope],
        )?;
    }
    engine.db.execute(
        "UPDATE file_recipients SET next_index=?3 WHERE id=?1 AND peer=?2",
        params![id, peer, next + count],
    )?;
    Ok(())
}

fn cancel_frames(engine: &Engine<'_>, id: Id) -> Result<()> {
    engine.db.execute(
        "UPDATE frames SET raw=NULL,terminal=1 WHERE id IN (SELECT envelope FROM file_sent WHERE id=?1)", [id],
    )?;
    Ok(())
}

pub(crate) fn cancel_previous(engine: &Engine<'_>, group: Id, epoch: u64) -> Result<()> {
    engine.db.execute(
        "UPDATE transfers SET state=?3,key=NULL WHERE conversation=?1 AND is_group=1 AND epoch<?2 AND state IN (0,1,4)",
        params![group, epoch, CANCELLED],
    )?;
    engine.db.execute(
        "UPDATE frames SET raw=NULL,terminal=1 WHERE id IN
         (SELECT f.envelope FROM file_sent f JOIN transfers t ON t.id=f.id WHERE t.conversation=?1 AND t.state=?2)",
        params![group, CANCELLED],
    )?;
    Ok(())
}

pub(crate) fn prune(engine: &Engine<'_>) -> Result<()> {
    engine.db.execute(
        "UPDATE transfers SET state=?2,key=NULL WHERE expires<=?1 AND state IN (0,1,4)",
        params![engine.now, CANCELLED],
    )?;
    engine.db.execute(
        "DELETE FROM chunks WHERE rowid IN
         (SELECT c.rowid FROM chunks c JOIN transfers t ON t.id=c.id WHERE t.state=3 LIMIT 64)",
        [],
    )?;
    engine.db.execute(
        "DELETE FROM transfers WHERE expires<=?1 AND state=3 AND NOT EXISTS(SELECT 1 FROM chunks c WHERE c.id=transfers.id)",
        [engine.now],
    )?;
    let expiry = engine.now.saturating_sub(engine.limits.history_ms);
    engine.db.execute(
        "DELETE FROM transfers WHERE id IN (SELECT id FROM transfers WHERE state=2 AND expires<=?1 LIMIT 1)",
        [expiry],
    )?;
    Ok(())
}
