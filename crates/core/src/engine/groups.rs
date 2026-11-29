use anyhow::{Context, Result, ensure};
use openmls::prelude::MlsGroup;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use tls_codec::Serialize as _;

use super::{Content, Engine, Node, id_column};
use crate::{Id, mls, random, store::DAY, wire::Kind};

const GROUP_CAP: u64 = 64;
const INVITE_CAP: u64 = 128;
const COMMIT_HISTORY: u64 = 32;

pub(super) struct GroupMeta {
    pub owner: Id,
    pub title: String,
    pub active: bool,
}

#[derive(Serialize)]
pub struct GroupView {
    id: String,
    owner: String,
    title: String,
    active: bool,
    recovery_required: bool,
    members: Vec<String>,
    epoch: Option<u64>,
}

#[derive(Serialize)]
pub struct InvitationView {
    token: String,
    group: String,
    peer: String,
    title: String,
    incoming: bool,
    accepted: bool,
}

impl Node {
    pub fn create_group(&mut self, title: &str, now: u64) -> Result<Id> {
        valid_title(title)?;
        self.write(now, |engine| {
            engine.check_group_cap()?;
            let id = random()?;
            mls::create(&engine.provider, engine.signer, engine.card, id)?;
            engine.db.execute(
                "INSERT INTO mesh_groups(id,owner,title) VALUES(?1,?2,?3)",
                params![id, engine.card.root, title],
            )?;
            Ok(id)
        })
    }

    pub fn invite(&mut self, group: Id, peer: Id, now: u64) -> Result<Id> {
        self.write(now, |engine| engine.invite(group, peer))
    }

    pub fn reinvite(&mut self, group: Id, peer: Id, now: u64) -> Result<Id> {
        self.write(now, |engine| {
            let state = engine.require_owned(group)?;
            if mls::roster(&state)?.contains_key(&peer) {
                engine.remove(group, peer)?;
            }
            engine.invite(group, peer)
        })
    }

    pub fn remove_member(&mut self, group: Id, peer: Id, now: u64) -> Result<()> {
        self.write(now, |engine| engine.remove(group, peer))
    }

    pub fn accept_invite(&mut self, token: Id, now: u64) -> Result<()> {
        self.write(now, |engine| {
            let (id, peer): (Id, Id) = engine
                .db
                .query_row(
                    "SELECT id,peer FROM invitations WHERE token=?1 AND incoming=1 AND expires>?2",
                    params![token, now],
                    |row| Ok((id_column(row, 0)?, id_column(row, 1)?)),
                )
                .optional()?
                .context("invitation expired or missing")?;
            let prekey = engine.issue(peer, Some(id), Some(token))?;
            engine
                .db
                .execute("UPDATE invitations SET accepted=1 WHERE token=?1", [token])?;
            engine.send_direct_control(peer, &Content::InviteKey(Box::new(prekey)))
        })
    }

    pub fn groups(&self) -> Result<Vec<GroupView>> {
        let provider = mls::Provider::new(&self.db);
        let mut query = self
            .db
            .prepare("SELECT id,owner,title,active,recovery FROM mesh_groups ORDER BY rowid")?;
        let mut rows = query.query([])?;
        let mut groups = Vec::new();
        while let Some(row) = rows.next()? {
            let id = id_column(row, 0)?;
            let state = mls::load(&provider, id)?;
            let members = state
                .as_ref()
                .map(mls::roster)
                .transpose()?
                .map(|roster| roster.into_keys().map(hex::encode).collect())
                .unwrap_or_default();
            groups.push(GroupView {
                id: hex::encode(id),
                owner: hex::encode(id_column(row, 1)?),
                title: row.get(2)?,
                active: row.get(3)?,
                recovery_required: row.get(4)?,
                members,
                epoch: state.map(|group| group.epoch().as_u64()),
            });
        }
        Ok(groups)
    }

    pub fn invitations(&self, now: u64) -> Result<Vec<InvitationView>> {
        let mut query = self.db.prepare(
            "SELECT token,id,peer,title,incoming,accepted FROM invitations WHERE expires>?1 ORDER BY rowid",
        )?;
        Ok(query
            .query_map([now], |row| {
                Ok(InvitationView {
                    token: hex::encode(id_column(row, 0)?),
                    group: hex::encode(id_column(row, 1)?),
                    peer: hex::encode(id_column(row, 2)?),
                    title: row.get(3)?,
                    incoming: row.get(4)?,
                    accepted: row.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }
}

fn valid_title(title: &str) -> Result<()> {
    ensure!(
        !title.trim().is_empty() && title.len() <= 120,
        "group title must contain 1 to 120 bytes"
    );
    Ok(())
}

impl Engine<'_> {
    pub(super) fn group_meta(&self, id: Id) -> Result<Option<GroupMeta>> {
        Ok(self
            .db
            .query_row(
                "SELECT owner,title,active FROM mesh_groups WHERE id=?1",
                [id],
                |row| {
                    Ok(GroupMeta {
                        owner: id_column(row, 0)?,
                        title: row.get(1)?,
                        active: row.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    pub(super) fn require_group(&self, id: Id) -> Result<GroupMeta> {
        let meta = self.group_meta(id)?.context("unknown group")?;
        ensure!(meta.active, "group membership is inactive");
        Ok(meta)
    }

    pub(crate) fn active_group(&self, id: Id) -> Result<Option<MlsGroup>> {
        if self.group_meta(id)?.is_some_and(|meta| meta.active) {
            return mls::load(&self.provider, id);
        }
        Ok(None)
    }

    fn check_group_cap(&self) -> Result<()> {
        let count: u64 = self
            .db
            .query_row("SELECT count(*) FROM mesh_groups", [], |row| row.get(0))?;
        ensure!(count < GROUP_CAP, "group quota is full");
        Ok(())
    }

    fn check_invite_cap(&self) -> Result<()> {
        let count: u64 = self
            .db
            .query_row("SELECT count(*) FROM invitations", [], |row| row.get(0))?;
        ensure!(count < INVITE_CAP, "invitation quota is full");
        Ok(())
    }

    fn require_owned(&self, id: Id) -> Result<MlsGroup> {
        let meta = self.require_group(id)?;
        ensure!(meta.owner == self.card.root, "group owner required");
        mls::load(&self.provider, id)?.context("missing MLS state")
    }

    fn invite(&self, id: Id, peer: Id) -> Result<Id> {
        let state = self.require_owned(id)?;
        ensure!(
            !mls::roster(&state)?.contains_key(&peer),
            "already a group member"
        );
        self.check_invite_cap()?;
        let token = random()?;
        let title = self.require_group(id)?.title;
        self.db.execute(
            "INSERT OR REPLACE INTO invitations(token,id,peer,title,incoming,expires) VALUES(?1,?2,?3,?4,0,?5)",
            params![token, id, peer, title, self.now.saturating_add(self.limits.ttl_ms)],
        )?;
        self.send_direct_control(peer, &Content::Invite { id, token, title })?;
        Ok(token)
    }

    fn remove(&self, id: Id, peer: Id) -> Result<()> {
        ensure!(peer != self.card.root, "the group owner cannot be removed");
        let mut state = self.require_owned(id)?;
        let roster = mls::roster(&state)?;
        let (_, index) = roster.get(&peer).context("identity is not a member")?;
        let prior = state.epoch().as_u64();
        let (commit, _, _) = state.remove_members(&self.provider, self.signer, &[*index])?;
        state.merge_pending_commit(&self.provider)?;
        let recipients: Vec<_> = roster
            .into_keys()
            .filter(|peer| *peer != self.card.root)
            .collect();
        self.publish_commit(id, prior, &commit.tls_serialize_detached()?, &recipients)?;
        crate::files::cancel_previous(self, id, state.epoch().as_u64())
    }

    pub(super) fn group_control(&self, peer: Id, body: Content) -> Result<()> {
        match body {
            Content::Invite { id, token, title } => {
                valid_title(&title)?;
                self.check_invite_cap()?;
                if let Some(meta) = self.group_meta(id)? {
                    ensure!(meta.owner == peer, "group owner changed");
                }
                self.db.execute(
                    "INSERT OR REPLACE INTO invitations(token,id,peer,title,incoming,expires) VALUES(?1,?2,?3,?4,1,?5)",
                    params![token, id, peer, title, self.now.saturating_add(self.limits.ttl_ms)],
                )?;
            }
            Content::InviteKey(prekey) => self.add_invited(peer, &prekey)?,
            Content::Join { id, token, welcome } => self.join(peer, id, token, &welcome)?,
            Content::CatchUp { id, from } => self.catch_up(peer, id, from)?,
            Content::Recovery { id } => {
                let meta = self.require_group(id)?;
                ensure!(meta.owner == peer, "only the owner can authorize recovery");
                self.db
                    .execute("UPDATE mesh_groups SET recovery=1 WHERE id=?1", [id])?;
            }
            _ => anyhow::bail!("invalid group management message"),
        }
        Ok(())
    }

    fn add_invited(&self, peer: Id, prekey: &crate::Prekey) -> Result<()> {
        ensure!(prekey.issuer == peer, "incorrect invitation recipient");
        prekey.verify(self.card.root, self.now)?;
        let id = prekey.scope.context("unexpected direct key package")?;
        let expected: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM invitations WHERE token=?1 AND id=?2 AND peer=?3 AND incoming=0 AND expires>?4)",
            params![prekey.token, id, peer, self.now], |row| row.get(0),
        )?;
        ensure!(expected, "invitation is missing or expired");
        let mut state = self.require_owned(id)?;
        let roster = mls::roster(&state)?;
        ensure!(
            roster.len() < mls::MAX_MEMBERS && !roster.contains_key(&peer),
            "member limit or duplicate"
        );
        let card = self.require_contact(peer)?;
        let package = mls::verify_package(&self.provider, &prekey.package, &card)?;
        let prior = state.epoch().as_u64();
        let (commit, welcome, _) = state.add_members(&self.provider, self.signer, &[package])?;
        state.merge_pending_commit(&self.provider)?;
        mls::require_roster_member(&state, &card)?;
        let recipients: Vec<_> = roster
            .into_keys()
            .filter(|peer| *peer != self.card.root)
            .collect();
        self.publish_commit(id, prior, &commit.tls_serialize_detached()?, &recipients)?;
        self.send_direct_control(
            peer,
            &Content::Join {
                id,
                token: prekey.token,
                welcome: welcome.tls_serialize_detached()?,
            },
        )?;
        self.db
            .execute("DELETE FROM invitations WHERE token=?1", [prekey.token])?;
        crate::files::cancel_previous(self, id, state.epoch().as_u64())
    }

    fn join(&self, peer: Id, id: Id, token: Id, welcome: &[u8]) -> Result<()> {
        let title: String = self.db.query_row(
            "SELECT title FROM invitations WHERE token=?1 AND id=?2 AND peer=?3 AND incoming=1 AND accepted=1 AND expires>?4",
            params![token, id, peer, self.now], |row| row.get(0),
        ).optional()?.context("no accepted invitation for this group")?;
        let key_ref = self.issued_key_ref(peer, Some(id), token)?;
        let owner = self.require_contact(peer)?;
        let old_epoch = if let Some(mut previous) = mls::load(&self.provider, id)? {
            ensure!(
                self.group_meta(id)?.is_some_and(|meta| meta.owner == peer),
                "group owner changed"
            );
            let epoch = previous.epoch().as_u64();
            use openmls_traits::OpenMlsProvider as _;
            previous.delete(self.provider.storage())?;
            Some(epoch)
        } else {
            self.check_group_cap()?;
            None
        };
        let state = mls::enter(&self.provider, welcome, id, &key_ref, &owner)?;
        ensure!(
            old_epoch.is_none_or(|epoch| epoch < state.epoch().as_u64()),
            "recovery epoch must advance"
        );
        mls::require_roster_member(&state, &owner)?;
        mls::require_roster_member(&state, self.card)?;
        self.db.execute(
            "INSERT INTO mesh_groups(id,owner,title) VALUES(?1,?2,?3)
             ON CONFLICT(id) DO UPDATE SET active=1,recovery=0,title=excluded.title",
            params![id, peer, title],
        )?;
        self.db
            .execute("DELETE FROM invitations WHERE token=?1", [token])?;
        self.db
            .execute("DELETE FROM prekeys WHERE token=?1", [token])?;
        self.db.execute("DELETE FROM catchup WHERE id=?1", [id])?;
        crate::files::cancel_previous(self, id, state.epoch().as_u64())
    }

    fn publish_commit(&self, group: Id, epoch: u64, bytes: &[u8], recipients: &[Id]) -> Result<()> {
        let expires = self.now.saturating_add(30 * DAY);
        self.db.execute(
            "INSERT INTO commits VALUES(?1,?2,?3,?4,?5)",
            params![
                group,
                epoch,
                bytes,
                serde_json::to_vec(recipients)?,
                expires
            ],
        )?;
        self.db.execute(
            "DELETE FROM commits WHERE id=?1 AND epoch<?2",
            params![group, epoch.saturating_sub(COMMIT_HISTORY - 1)],
        )?;
        for &peer in recipients {
            self.enqueue(peer, Kind::Commit, bytes.to_vec(), expires)?;
        }
        Ok(())
    }

    pub(super) fn request_catchup(&self, id: Id, owner: Id, epoch: u64) -> Result<()> {
        if owner == self.card.root {
            return Ok(());
        }
        let due: bool = self.db.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM catchup WHERE id=?1 AND epoch=?2 AND retry>?3)",
            params![id, epoch, self.now],
            |row| row.get(0),
        )?;
        if due {
            self.send_direct_control(owner, &Content::CatchUp { id, from: epoch })?;
            self.db.execute(
                "INSERT OR REPLACE INTO catchup VALUES(?1,?2,?3)",
                params![id, epoch, self.now.saturating_add(300_000)],
            )?;
        }
        Ok(())
    }

    fn catch_up(&self, peer: Id, group: Id, from: u64) -> Result<()> {
        let state = self.require_owned(group)?;
        let roster = mls::roster(&state)?;
        ensure!(
            roster.contains_key(&peer),
            "catch-up requires current membership"
        );
        let current = state.epoch().as_u64();
        if from >= current {
            return Ok(());
        }
        let mut query = self.db.prepare(
            "SELECT epoch,data,recipients,expires FROM commits WHERE id=?1 AND epoch>=?2 AND expires>?3 ORDER BY epoch",
        )?;
        let mut rows = query.query(params![group, from, self.now])?;
        let mut commits = Vec::new();
        let mut expect = from;
        while let Some(row) = rows.next()? {
            let epoch: u64 = row.get(0)?;
            let recipients: Vec<Id> = serde_json::from_slice(&row.get::<_, Vec<u8>>(2)?)?;
            if epoch != expect || !recipients.contains(&peer) {
                break;
            }
            commits.push((row.get::<_, Vec<u8>>(1)?, row.get::<_, u64>(3)?));
            expect += 1;
        }
        if expect != current {
            return self.send_direct_control(peer, &Content::Recovery { id: group });
        }
        for (bytes, expires) in commits {
            self.enqueue(peer, Kind::Commit, bytes, expires)?;
        }
        Ok(())
    }
}
