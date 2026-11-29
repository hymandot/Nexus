use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use libp2p_identity::Keypair;
use nexus_core::{
    Limits, Node,
    wire::{Frame, Kind, root},
};

const NOW: u64 = 1_800_000_000_000;
const PASSWORD: &str = "benchmark-fixture-password";

fn setup(parent: &std::path::Path, name: &str) -> Node {
    Node::open(&parent.join(name), PASSWORD, Limits::default()).unwrap()
}

fn bench(c: &mut Criterion) {
    let temp = tempfile::tempdir().unwrap();
    let mut a = setup(temp.path(), "a");
    let mut b = setup(temp.path(), "b");
    let a_card = a.card();
    let b_card = b.card();
    a.pin_contact(b_card.clone(), b_card.fingerprint(), "")
        .unwrap();
    b.pin_contact(a_card.clone(), a_card.fingerprint(), "")
        .unwrap();
    let prekey = b.export_prekey(a.id(), NOW).unwrap();
    a.import_prekey(&prekey, NOW).unwrap();
    a.send_text(b.id(), false, "Initialize MLS", NOW).unwrap();

    let key = Keypair::generate_ed25519();
    let target = root(&Keypair::generate_ed25519()).unwrap();
    let payload = vec![7_u8; 1024];
    let frame = Frame::new(&key, target, NOW, NOW + 86_400_000, 8, Kind::Mls, payload).unwrap();
    let serialized = frame.forward(1).unwrap();

    c.bench_function("verify_and_forward_envelope", |bench| {
        bench.iter(|| {
            Frame::decode(black_box(&serialized), NOW)
                .unwrap()
                .forward(2)
                .unwrap()
        })
    });
    c.bench_function("sqlcipher_read_profile_counters", |bench| {
        bench.iter(|| black_box(a.diagnostics().unwrap()))
    });
    libsodium_rs::ensure_init().unwrap();
    use libsodium_rs::crypto_aead::xchacha20poly1305 as aead;
    let key = aead::Key::from_bytes(&[42_u8; 32]).unwrap();
    let chunk = [0_u8; 32 * 1024];
    c.bench_function("xchacha20poly1305_encrypt_32kib", |bench| {
        bench.iter(|| {
            let nonce = aead::Nonce::generate();
            aead::encrypt(black_box(&chunk), None, &nonce, &key).unwrap()
        })
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
