use std::path::Path;

use anyhow::{Context, Result, ensure};
use libp2p_identity::Keypair;
use nexus_core::{
    Custody, Id, Limits, Node,
    wire::{Frame, Kind, random, root},
};
use proptest::prelude::*;
use tempfile::TempDir;

const NOW: u64 = 1_800_000_000_000;
const PASSWORD: &str = "fixture-strong-passphrase";
const TXT: &str = "encrypted offline test";

struct Pair {
    a: Node,
    b: Node,
    dir: TempDir,
    now: u64,
}

fn open(path: &Path, name: &str) -> Result<Node> {
    Node::open(&path.join(name), PASSWORD, Limits::default())
}

impl Pair {
    fn new(prekey: bool) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let mut a = open(dir.path(), "a")?;
        let mut b = open(dir.path(), "b")?;
        let a_card = a.card();
        let b_card = b.card();
        a.approve_neighbor(b.id(), None)?;
        b.approve_neighbor(a.id(), None)?;
        a.pin_contact(b_card.clone(), b_card.fingerprint(), "B")?;
        b.pin_contact(a_card.clone(), a_card.fingerprint(), "A")?;
        if prekey {
            a.import_prekey(&b.export_prekey(a.id(), NOW)?, NOW)?;
        }
        Ok(Self {
            a,
            b,
            dir,
            now: NOW,
        })
    }

    fn run(&mut self, rounds: usize) -> Result<()> {
        for _ in 0..rounds {
            self.now += 500;
            self.a.tick(self.now)?;
            self.b.tick(self.now)?;
            exchange(&mut self.a, &mut self.b, self.now)?;
            exchange(&mut self.b, &mut self.a, self.now)?;
        }
        Ok(())
    }

    fn initial(&mut self) -> Result<Id> {
        let id = self.a.send_text(self.b.id(), false, TXT, self.now)?;
        self.run(15)?;
        ensure!(self.a.delivered_at(id)?.is_some());
        Ok(id)
    }
}

fn exchange(from: &mut Node, to: &mut Node, now: u64) -> Result<()> {
    for message in from.next_for(to.id(), now, 8)? {
        let ack = to.receive(from.id(), &message.bytes, now)?;
        from.custody(to.id(), message.id, message.hops, ack)?;
    }
    Ok(())
}

#[test]
fn routed_first_contact_and_encrypted_reopen() -> Result<()> {
    let mut pair = Pair::new(false)?;
    let id = pair.initial()?;
    assert_eq!(pair.b.inbox_count(id)?, 1);
    let Pair { a, b, dir, now } = pair;
    drop(b);
    assert!(
        Node::open(
            &dir.path().join("b"),
            "wrong-passphrase!",
            Limits::default()
        )
        .is_err()
    );
    let db = std::fs::read(dir.path().join("b/mesh.db"))?;
    assert!(!db.starts_with(b"SQLite format 3"));
    assert!(!db.windows(TXT.len()).any(|part| part == TXT.as_bytes()));
    let b = open(dir.path(), "b")?;
    let message = b.messages(Some(a.id()), None, 1, now)?;
    assert_eq!(message[0].text, TXT);
    assert_eq!(message[0].status, "received");
    Ok(())
}

#[test]
fn out_of_order_welcome_and_restart_replay() -> Result<()> {
    let mut pair = Pair::new(true)?;
    let id = pair.a.send_text(pair.b.id(), false, TXT, pair.now)?;
    let outbound = pair.a.next_for(pair.b.id(), pair.now, 8)?;
    let cipher = outbound
        .iter()
        .find(|out| out.kind == Kind::Mls)
        .context("missing message")?;
    let welcome = outbound
        .iter()
        .find(|out| out.kind == Kind::Bootstrap)
        .context("missing Welcome")?;
    assert_eq!(
        pair.b.receive(pair.a.id(), &cipher.bytes, pair.now)?,
        Custody::Stored
    );
    assert_eq!(pair.b.inbox_count(id)?, 0);
    assert_eq!(
        pair.b.receive(pair.a.id(), &welcome.bytes, pair.now)?,
        Custody::Stored
    );
    pair.run(10)?;
    let Pair { a, b, dir, now } = pair;
    drop(b);
    let mut b = open(dir.path(), "b")?;
    assert_eq!(b.receive(a.id(), &cipher.bytes, now)?, Custody::Stored);
    assert_eq!(b.inbox_count(id)?, 1);
    let mut changed = cipher.bytes.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert_eq!(b.receive(a.id(), &changed, now)?, Custody::Rejected);
    Ok(())
}

#[test]
fn signed_receipt_from_the_wrong_peer_does_not_deliver() -> Result<()> {
    let mut pair = Pair::new(true)?;
    let id = pair.a.send_text(pair.b.id(), false, TXT, pair.now)?;
    let (original, _) = pair.a.delivery_queued_at(id)?.context("missing delivery")?;
    let adversary = Keypair::generate_ed25519();
    let adversary_id = root(&adversary)?;
    pair.a.approve_neighbor(adversary_id, None)?;
    let fake = Frame::new(
        &adversary,
        pair.a.id(),
        NOW,
        NOW + 2000,
        8,
        Kind::Receipt,
        original.to_vec(),
    )?;
    pair.a.receive(adversary_id, &fake.forward(1)?, NOW)?;
    assert!(pair.a.delivered_at(id)?.is_none());
    assert!(pair.a.has_frame(original)?);
    pair.run(10)?;
    assert!(pair.a.delivered_at(id)?.is_some());
    Ok(())
}

#[test]
fn relay_needs_explicit_neighbor_approval_and_enforces_quota() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut relay = Node::open(
        &dir.path().join("relay"),
        PASSWORD,
        Limits {
            queue_rows: 64,
            ..Limits::default()
        },
    )?;
    let origin = Keypair::generate_ed25519();
    let sender = root(&origin)?;
    let destination = root(&Keypair::generate_ed25519())?;
    let make = || {
        Frame::new(
            &origin,
            destination,
            NOW,
            NOW + 1_000,
            8,
            Kind::Mls,
            b"ciphertext".to_vec(),
        )
    };
    assert_eq!(
        relay.receive(sender, &make()?.forward(1)?, NOW)?,
        Custody::Rejected
    );
    relay.approve_neighbor(sender, None)?;
    let first = make()?.forward(1)?;
    for _ in 0..5 {
        assert_eq!(relay.receive(sender, &first, NOW)?, Custody::Stored);
    }
    for _ in 1..32 {
        assert_eq!(
            relay.receive(sender, &make()?.forward(1)?, NOW)?,
            Custody::Stored
        );
    }
    assert_eq!(
        relay.receive(sender, &make()?.forward(1)?, NOW)?,
        Custody::Busy
    );
    assert_eq!(relay.diagnostics()?.replay_rows, 32);
    relay.tick(NOW + 1_000)?;
    assert_eq!(
        relay.receive(sender, &first, NOW + 1_000)?,
        Custody::Rejected
    );
    assert_eq!(relay.diagnostics()?.replay_rows, 0);
    Ok(())
}

#[test]
fn group_invitation_member_send_and_removal() -> Result<()> {
    let mut pair = Pair::new(false)?;
    let group = pair.a.create_group("Team", pair.now)?;
    let token = pair.a.invite(group, pair.b.id(), pair.now)?;
    assert!(
        pair.b
            .send_text(group, true, "not joined", pair.now)
            .is_err()
    );
    pair.run(5)?;
    pair.b.accept_invite(token, pair.now)?;
    pair.run(7)?;
    let id = pair.b.send_text(group, true, "from a member", pair.now)?;
    pair.run(10)?;
    assert_eq!(pair.a.inbox_count(id)?, 1);
    assert!(pair.b.remove_member(group, pair.a.id(), pair.now).is_err());
    pair.a.remove_member(group, pair.b.id(), pair.now)?;
    pair.run(10)?;
    assert!(
        pair.b
            .send_text(group, true, "after removal", pair.now)
            .is_err()
    );
    Ok(())
}

#[test]
fn file_transfer_resumes_after_receiver_restart() -> Result<()> {
    let mut pair = Pair::new(true)?;
    let data: Vec<u8> = (0..400_000).map(|index| (index % 251) as u8).collect();
    let input = pair.dir.path().join("input.bin");
    let output = pair.dir.path().join("output.bin");
    std::fs::write(&input, &data)?;
    let transfer = pair.a.offer_file(pair.b.id(), false, &input, pair.now)?;
    pair.run(5)?;
    pair.b.accept_file(transfer, pair.now)?;
    pair.run(2)?;
    assert!(pair.b.export_file(transfer, &output).is_err());
    let Pair { a, b, dir, now } = pair;
    drop(b);
    let b = open(dir.path(), "b")?;
    let mut pair = Pair { a, b, dir, now };
    pair.run(25)?;
    pair.b.export_file(transfer, &output)?;
    assert_eq!(std::fs::read(&output)?, data);
    assert!(pair.b.export_file(transfer, &output).is_err());
    Ok(())
}

#[test]
fn expired_and_oversize_frames_are_rejected() -> Result<()> {
    let key = Keypair::generate_ed25519();
    let destination = random()?;
    let frame = Frame::new(
        &key,
        destination,
        NOW,
        NOW + 1000,
        1,
        Kind::Mls,
        b"ciphertext".to_vec(),
    )?;
    assert!(frame.forward(2).is_err());
    assert!(Frame::decode(&frame.forward(1)?, NOW + 1000).is_err());
    assert!(Frame::decode(&vec![0; 128 * 1024 + 1], NOW).is_err());
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn signed_fields_survive_forwarding_and_reject_mutation(payload in proptest::collection::vec(any::<u8>(), 0..1024), hops in 1_u8..17, mask in 1_u8..255) {
        let key = Keypair::generate_ed25519();
        let frame = Frame::new(&key, random().unwrap(), NOW, NOW + 10_000, 16, Kind::Mls, payload).unwrap();
        let mut encoded = frame.forward(hops).unwrap();
        let decoded = Frame::decode(&encoded, NOW).unwrap();
        prop_assert_eq!(decoded.id(), frame.id());
        prop_assert_eq!(decoded.hops, hops);
        encoded[4] ^= mask;
        prop_assert!(Frame::decode(&encoded, NOW).is_err());
    }

    #[test]
    fn arbitrary_frame_input_is_bounded(input in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let result = Frame::decode(&input, NOW);
        prop_assert!(result.is_err());
    }
}

#[test]
fn delayed_prior_epoch_can_be_read_after_membership_changes() -> Result<()> {
    let mut pair = Pair::new(true)?;
    pair.initial()?;
    let group = pair.a.create_group("Team", pair.now)?;
    let token = pair.a.invite(group, pair.b.id(), pair.now)?;
    pair.run(5)?;
    pair.b.accept_invite(token, pair.now)?;
    pair.run(7)?;
    let message = pair
        .b
        .send_text(group, true, "queued while still a member", pair.now)?;
    let frames = pair.b.next_for(pair.a.id(), pair.now, 8)?;
    let queued = frames
        .iter()
        .find(|frame| frame.kind == Kind::Mls)
        .context("missing delayed message")?;
    pair.a.remove_member(group, pair.b.id(), pair.now)?;
    assert_eq!(
        pair.a.receive(pair.b.id(), &queued.bytes, pair.now)?,
        Custody::Stored
    );
    assert_eq!(pair.a.inbox_count(message)?, 1);
    Ok(())
}

#[test]
fn a_profile_has_a_single_writer() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let first = open(dir.path(), "a")?;
    assert!(open(dir.path(), "a").is_err());
    drop(first);
    open(dir.path(), "a")?;
    Ok(())
}

#[test]
fn a_shorter_route_can_reach_the_previous_ingress() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut relay = open(dir.path(), "relay")?;
    let source = Keypair::generate_ed25519();
    let origin = root(&source)?;
    let old_ingress = root(&Keypair::generate_ed25519())?;
    relay.approve_neighbor(origin, None)?;
    relay.approve_neighbor(old_ingress, None)?;
    let frame = Frame::new(
        &source,
        random()?,
        NOW,
        NOW + 4000,
        5,
        Kind::Mls,
        b"encrypted".to_vec(),
    )?;
    assert_eq!(
        relay.receive(old_ingress, &frame.forward(5)?, NOW)?,
        Custody::Stored
    );
    assert!(relay.next_for(origin, NOW, 1)?.is_empty());
    assert_eq!(
        relay.receive(origin, &frame.forward(1)?, NOW)?,
        Custody::Stored
    );
    let outgoing = relay.next_for(old_ingress, NOW, 1)?;
    assert_eq!(outgoing.len(), 1);
    assert_eq!(outgoing[0].id, frame.id());
    assert_eq!(outgoing[0].hops, 2);
    relay.custody(old_ingress, outgoing[0].id, 2, Custody::Stored)?;
    assert!(relay.next_for(old_ingress, NOW + 2000, 1)?.is_empty());
    Ok(())
}
