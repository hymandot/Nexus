use anyhow::{Result, ensure};
use nexus_core::Limits;
use nexus_sim::Simulator;

#[test]
fn cycles_and_loss_keep_single_endpoint_delivery() -> Result<()> {
    for seed in [1, 17, 91] {
        let mut sim = Simulator::new(4, seed, Limits::default())?;
        for (a, b) in [(0, 1), (1, 2), (2, 0), (2, 3), (1, 3)] {
            sim.link(a, b, 23, 60, 280)?;
        }
        sim.trust(0, 3)?;
        let id = sim.send(0, 3, "acyclic acceptance through cyclic paths")?;
        ensure!(
            sim.until(90_000, |sim| Ok(sim.node(0)?.delivered_at(id)?.is_some()))?,
            "seed {seed}"
        );
        sim.until(5_000, |_| Ok(false))?;
        assert_eq!(sim.node(3)?.inbox_count(id)?, 1);
        assert!(sim.dropped > 0);
        assert!(sim.packets < 1000);
    }
    Ok(())
}

#[test]
fn connected_topology_can_exceed_hop_budget_and_expire() -> Result<()> {
    let limits = Limits {
        hops: 1,
        ttl_ms: 2_000,
        ..Limits::default()
    };
    let mut sim = Simulator::new(3, 42, limits)?;
    sim.link(0, 1, 0, 50, 0)?;
    sim.link(1, 2, 0, 50, 0)?;
    sim.trust(0, 2)?;
    let id = sim.send(0, 2, "cannot reach beyond the signed hop ceiling")?;
    assert!(sim.connected(0, 2));
    sim.until(3_000, |_| Ok(false))?;
    assert_eq!(sim.node(2)?.inbox_count(id)?, 0);
    assert!(sim.node(0)?.delivered_at(id)?.is_none());
    assert_eq!(
        sim.node(0)?.messages(None, None, 1, sim.now)?[0].status,
        "expired"
    );
    Ok(())
}
