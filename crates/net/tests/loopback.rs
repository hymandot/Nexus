use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use nexus_core::{Limits, Node};
use nexus_net::Mesh;

const NOW: u64 = 1_800_000_000_000;
const PASSWORD: &str = "loopback-test-passphrase";

async fn run_transport(layer: &str) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut a = Node::open(&dir.path().join("a"), PASSWORD, Limits::default())?;
    let mut b = Node::open(&dir.path().join("b"), PASSWORD, Limits::default())?;
    let a_card = a.card();
    let b_card = b.card();
    a.pin_contact(b_card.clone(), b_card.fingerprint(), "")?;
    b.pin_contact(a_card.clone(), a_card.fingerprint(), "")?;
    b.approve_neighbor(a.id(), None)?;
    let prekey = b.export_prekey(a.id(), NOW)?;
    a.import_prekey(&prekey, NOW)?;

    let mut a_mesh = Mesh::open(
        &a,
        "/ip4/127.0.0.1/tcp/0",
        "/ip4/127.0.0.1/udp/0/quic-v1",
        false,
    )?;
    let mut b_mesh = Mesh::open(
        &b,
        "/ip4/127.0.0.1/tcp/0",
        "/ip4/127.0.0.1/udp/0/quic-v1",
        false,
    )?;
    let started = Instant::now();
    let clock = || NOW + started.elapsed().as_millis() as u64;
    let address = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(address) = b_mesh
                .listeners()
                .into_iter()
                .find(|address| address.contains(layer))
            {
                break Ok::<_, anyhow::Error>(address);
            }
            b_mesh.step(&mut b, clock).await?;
        }
    })
    .await
    .context("listener did not start")??;

    a.approve_neighbor(b.id(), Some(&address))?;
    a_mesh.refresh(&a)?;
    let message = a.send_text(
        b.id(),
        false,
        "live receive and durable acknowledgment",
        clock(),
    )?;
    let mut timer = tokio::time::interval(Duration::from_millis(35));
    tokio::time::timeout(Duration::from_secs(15), async {
        while a.delivered_at(message)?.is_none() {
            tokio::select! {
                event = a_mesh.step(&mut a, clock) => event?,
                event = b_mesh.step(&mut b, clock) => event?,
                _ = timer.tick() => {
                    let now = clock();
                    a.tick(now)?;
                    b.tick(now)?;
                    a_mesh.pump(&mut a, now)?;
                    b_mesh.pump(&mut b, now)?;
                }
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("live message delivery timed out")??;
    ensure!(b.inbox_count(message)? == 1, "expected one inbox message");
    Ok(())
}

#[tokio::test]
async fn tcp_noise_yamux_loopback() -> Result<()> {
    run_transport("/tcp/").await
}

#[tokio::test]
async fn quic_loopback() -> Result<()> {
    run_transport("/udp/").await
}
