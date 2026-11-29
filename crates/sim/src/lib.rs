use std::{collections::BTreeMap, fs, path::PathBuf, time::Instant};

use anyhow::{Context, Result, ensure};
use nexus_core::{Custody, Id, Limits, Node, Outgoing, random};
use serde::Serialize;

const START: u64 = 1_800_000_000_000;
const STEP: u64 = 50;
const MAX_NODES: usize = 32;
const MAX_EVENTS: usize = 4096;

#[derive(Clone, Copy)]
struct Link {
    enabled: bool,
    generation: u64,
    loss_percent: u8,
    min_latency: u64,
    jitter: u64,
}

struct Slot {
    path: PathBuf,
    node: Option<Node>,
}

enum Packet {
    Data(Outgoing),
    Ack { id: Id, hops: u8, result: Custody },
}

struct Event {
    from: usize,
    to: usize,
    generation: u64,
    packet: Packet,
}

pub struct Simulator {
    pub now: u64,
    slots: Vec<Slot>,
    links: BTreeMap<(usize, usize), Link>,
    events: BTreeMap<(u64, u64), Event>,
    password: zeroize::Zeroizing<String>,
    limits: Limits,
    rng: u64,
    sequence: u64,
    pub dropped: u64,
    pub packets: u64,
    _temp: tempfile::TempDir,
}

fn link_key(a: usize, b: usize) -> (usize, usize) {
    (a.min(b), a.max(b))
}

impl Simulator {
    pub fn new(count: usize, seed: u64, limits: Limits) -> Result<Self> {
        ensure!((2..=MAX_NODES).contains(&count), "invalid simulator size");
        let temp = tempfile::tempdir()?;
        let password = zeroize::Zeroizing::new(format!("{:?}", random::<32>()?));
        let mut slots = Vec::with_capacity(count);
        for index in 0..count {
            let path = temp.path().join(index.to_string());
            let node = Node::open(&path, &password, limits)?;
            slots.push(Slot {
                path,
                node: Some(node),
            });
        }
        Ok(Self {
            now: START,
            slots,
            links: BTreeMap::new(),
            events: BTreeMap::new(),
            password,
            limits,
            rng: seed,
            sequence: 0,
            dropped: 0,
            packets: 0,
            _temp: temp,
        })
    }

    pub fn node(&self, index: usize) -> Result<&Node> {
        self.slots
            .get(index)
            .and_then(|slot| slot.node.as_ref())
            .context("node is offline")
    }

    pub fn node_mut(&mut self, index: usize) -> Result<&mut Node> {
        self.slots
            .get_mut(index)
            .and_then(|slot| slot.node.as_mut())
            .context("node is offline")
    }

    pub fn trust(&mut self, a: usize, b: usize) -> Result<()> {
        let a_card = self.node(a)?.card();
        let b_card = self.node(b)?.card();
        self.node_mut(a)?
            .pin_contact(b_card.clone(), b_card.fingerprint(), "")?;
        self.node_mut(b)?
            .pin_contact(a_card.clone(), a_card.fingerprint(), "")?;
        Ok(())
    }

    pub fn link(
        &mut self,
        a: usize,
        b: usize,
        loss_percent: u8,
        min_latency: u64,
        jitter: u64,
    ) -> Result<()> {
        ensure!(
            a != b
                && loss_percent <= 100
                && (1..=10_000).contains(&min_latency)
                && jitter <= 10_000,
            "invalid simulated link"
        );
        let a_id = self.node(a)?.id();
        let b_id = self.node(b)?.id();
        self.node_mut(a)?.approve_neighbor(b_id, None)?;
        self.node_mut(b)?.approve_neighbor(a_id, None)?;
        self.links.insert(
            link_key(a, b),
            Link {
                enabled: true,
                generation: 0,
                loss_percent,
                min_latency,
                jitter,
            },
        );
        Ok(())
    }

    pub fn set_link(&mut self, a: usize, b: usize, up: bool) -> Result<()> {
        let link = self
            .links
            .get_mut(&link_key(a, b))
            .context("unknown simulated link")?;
        link.enabled = up;
        link.generation += 1;
        if up && let (Ok(left), Ok(right)) = (self.node(a), self.node(b)) {
            let (a_id, b_id) = (left.id(), right.id());
            self.node_mut(a)?.reconnect(b_id)?;
            self.node_mut(b)?.reconnect(a_id)?;
        }
        Ok(())
    }

    pub fn set_node(&mut self, index: usize, online: bool) -> Result<()> {
        let slot = self
            .slots
            .get_mut(index)
            .context("unknown simulated node")?;
        if online && slot.node.is_none() {
            slot.node = Some(Node::open(&slot.path, &self.password, self.limits)?);
        } else if !online {
            slot.node.take();
        }
        for (&(a, b), link) in &mut self.links {
            if a == index || b == index {
                link.generation += 1;
            }
        }
        Ok(())
    }

    pub fn connected(&self, from: usize, to: usize) -> bool {
        if self.node(from).is_err() || self.node(to).is_err() {
            return false;
        }
        let mut seen = [false; MAX_NODES];
        let mut work = vec![from];
        seen[from] = true;
        while let Some(node) = work.pop() {
            if node == to {
                return true;
            }
            for (&(a, b), link) in &self.links {
                let next = if node == a {
                    b
                } else if node == b {
                    a
                } else {
                    continue;
                };
                if link.enabled && !seen[next] && self.node(next).is_ok() {
                    seen[next] = true;
                    work.push(next);
                }
            }
        }
        false
    }

    pub fn send(&mut self, a: usize, b: usize, text: &str) -> Result<Id> {
        let peer = self.node(b)?.id();
        let now = self.now;
        self.node_mut(a)?.send_text(peer, false, text, now)
    }

    fn rng(&mut self) -> u64 {
        self.rng = self.rng.wrapping_add(0x9e3779b97f4a7c15);
        let mut value = self.rng;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d049bb133111eb);
        value ^ (value >> 31)
    }

    fn schedule(&mut self, from: usize, to: usize, link: Link, packet: Packet) {
        self.packets += 1;
        if self.rng() % 100 < u64::from(link.loss_percent) || self.events.len() >= MAX_EVENTS {
            self.dropped += 1;
            return;
        }
        let delay = link.min_latency + self.rng() % (link.jitter + 1);
        self.sequence += 1;
        let key = (self.now + delay, self.sequence);
        self.events.insert(
            key,
            Event {
                from,
                to,
                generation: link.generation,
                packet,
            },
        );
    }

    pub fn step(&mut self) -> Result<()> {
        self.now += STEP;
        let now = self.now;
        while self
            .events
            .first_key_value()
            .is_some_and(|(key, _)| key.0 <= now)
        {
            let Some((_, event)) = self.events.pop_first() else {
                break;
            };
            let link = self.links[&link_key(event.from, event.to)];
            if !link.enabled || link.generation != event.generation {
                self.dropped += 1;
                continue;
            }
            let Ok(source) = self.node(event.from).map(Node::id) else {
                continue;
            };
            let Ok(destination) = self.node_mut(event.to) else {
                continue;
            };
            match event.packet {
                Packet::Data(out) => {
                    let result = destination.receive(source, &out.bytes, now)?;
                    self.schedule(
                        event.to,
                        event.from,
                        link,
                        Packet::Ack {
                            id: out.id,
                            hops: out.hops,
                            result,
                        },
                    );
                }
                Packet::Ack { id, hops, result } => {
                    destination.custody(source, id, hops, result)?
                }
            }
        }
        if !now.is_multiple_of(250) {
            return Ok(());
        }
        for slot in &mut self.slots {
            if let Some(node) = &mut slot.node {
                node.tick(now)?;
            }
        }
        let active: Vec<_> = self
            .links
            .iter()
            .filter(|(_, link)| link.enabled)
            .map(|(&key, &link)| (key, link))
            .collect();
        for ((a, b), link) in active {
            for (from, to) in [(a, b), (b, a)] {
                let Ok(peer) = self.node(to).map(Node::id) else {
                    continue;
                };
                let Ok(node) = self.node_mut(from) else {
                    continue;
                };
                for out in node.next_for(peer, now, 2)? {
                    self.schedule(from, to, link, Packet::Data(out));
                }
            }
        }
        Ok(())
    }

    pub fn until(
        &mut self,
        duration: u64,
        mut predicate: impl FnMut(&Self) -> Result<bool>,
    ) -> Result<bool> {
        let deadline = self.now.saturating_add(duration);
        loop {
            if predicate(self)? {
                return Ok(true);
            }
            if self.now >= deadline {
                return Ok(false);
            }
            self.step()?;
        }
    }
}

fn line(seed: u64, limits: Limits) -> Result<Simulator> {
    let mut sim = Simulator::new(5, seed, limits)?;
    for a in 0..4 {
        sim.link(a, a + 1, 13, 55, 85)?;
    }
    sim.trust(0, 4)?;
    let recipient = sim.node(4)?.id();
    let sender = sim.node(0)?.id();
    let now = sim.now;
    let prekey = sim.node_mut(4)?.export_prekey(sender, now)?;
    sim.node_mut(0)?.import_prekey(&prekey, now)?;
    ensure!(sim.node(4)?.id() == recipient, "recipient identity changed");
    Ok(sim)
}

#[derive(Serialize)]
pub struct Milestone {
    pub elapsed_ms: u64,
    pub event: &'static str,
}

#[derive(Serialize)]
pub struct Trace {
    pub scenario: &'static str,
    pub seed: u64,
    pub topology: &'static str,
    pub milestones: Vec<Milestone>,
    pub packets: u64,
    pub dropped_packets: u64,
    pub recipient_copies: u64,
    pub delivered: bool,
}

pub fn five_node_partition(seed: u64) -> Result<Trace> {
    let mut sim = line(seed, Limits::default())?;
    let mut milestones = Vec::new();
    let mut record = |now, event| {
        milestones.push(Milestone {
            elapsed_ms: now - START,
            event,
        })
    };
    sim.set_link(2, 3, false)?;
    let message = sim.send(0, 4, "Nexus crossed a partition.")?;
    let (envelope, _) = sim
        .node(0)?
        .delivery_queued_at(message)?
        .context("message was not enqueued")?;
    record(sim.now, "A queued encrypted message with C–D partitioned");
    ensure!(!sim.connected(0, 4), "unexpected end-to-end path");
    ensure!(
        sim.until(35_000, |sim| sim.node(2)?.has_frame(envelope))?,
        "C did not take custody"
    );
    record(sim.now, "C stored the envelope durably");
    sim.set_link(0, 1, false)?;
    sim.set_node(2, false)?;
    sim.set_node(2, true)?;
    ensure!(
        sim.node(2)?.has_frame(envelope)?,
        "C lost the envelope on restart"
    );
    record(
        sim.now,
        "A–B partitioned and C restarted with its queue intact",
    );
    sim.set_link(2, 3, true)?;
    ensure!(
        sim.until(90_000, |sim| {
            ensure!(!sim.connected(0, 4), "unexpected simultaneous path");
            Ok(sim.node(4)?.inbox_count(message)? == 1)
        })?,
        "E did not receive the message"
    );
    ensure!(
        sim.node(0)?.delivered_at(message)?.is_none(),
        "A marked it delivered before the receipt"
    );
    record(
        sim.now,
        "E accepted exactly one message with A still disconnected",
    );
    ensure!(
        sim.until(90_000, |sim| sim.node(2)?.receipt_waiting(envelope))?,
        "C did not receive E's signed receipt"
    );
    record(sim.now, "E's receipt reached C");
    sim.set_link(2, 3, false)?;
    sim.set_link(0, 1, true)?;
    ensure!(
        sim.until(90_000, |sim| Ok(sim
            .node(0)?
            .delivered_at(message)?
            .is_some()))?,
        "A did not receive the receipt"
    );
    let copies = sim.node(4)?.inbox_count(message)?;
    ensure!(
        copies == 1 && !sim.connected(0, 4),
        "delivery invariants failed"
    );
    record(
        sim.now,
        "A marked delivery after the signed receipt returned",
    );
    Ok(Trace {
        scenario: "five-node-partition",
        seed,
        topology: "A-B-C-D-E",
        milestones,
        packets: sim.packets,
        dropped_packets: sim.dropped,
        recipient_copies: copies,
        delivered: true,
    })
}

#[derive(Serialize)]
pub struct Benchmark {
    scenario: &'static str,
    seed: u64,
    attempted: usize,
    delivered: usize,
    expired: usize,
    virtual_p50_ms: Option<u64>,
    virtual_p95_ms: Option<u64>,
    virtual_p99_ms: Option<u64>,
    wall_seconds: f64,
    cpu_seconds: f64,
    cpu_percent: f64,
    peak_rss_kib: u64,
    delivered_per_second: f64,
    delivered_bytes_per_second: f64,
    toolchain: String,
    build_profile: &'static str,
    os: String,
    architecture: &'static str,
    cpu_model: String,
    logical_cpus_visible: usize,
    host_memory_kib: u64,
}

fn proc_field(path: &str, label: &str) -> Result<String> {
    let text = fs::read_to_string(path)?;
    text.lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key.trim() == label).then(|| value.trim().to_owned())
        })
        .with_context(|| format!("{label} is not available"))
}

fn kib(path: &str, label: &str) -> Result<u64> {
    let value = proc_field(path, label)?;
    Ok(value
        .split_whitespace()
        .next()
        .context("missing numeric value")?
        .parse()?)
}

fn process_cpu() -> f64 {
    let time = rustix::time::clock_gettime(rustix::time::ClockId::ProcessCPUTime);
    time.tv_sec as f64 + time.tv_nsec as f64 / 1e9
}

pub fn benchmark(seed: u64, count: usize, toolchain: &str) -> Result<Benchmark> {
    ensure!(
        (1..=1_000).contains(&count),
        "benchmark workload is limited to 1 to 1000 messages"
    );
    let limits = Limits {
        ttl_ms: 120_000,
        ..Limits::default()
    };
    let mut sim = line(seed, limits)?;
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")?;
    let distribution = fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|value| {
            value.lines().find_map(|line| {
                line.strip_prefix("PRETTY_NAME=")
                    .map(|name| name.trim_matches('"').to_owned())
            })
        });
    let os = format!(
        "{} (Linux {})",
        distribution.as_deref().unwrap_or("Linux"),
        kernel.trim()
    );
    let started = Instant::now();
    let cpu_start = process_cpu();
    sim.set_link(2, 3, false)?;
    let started_at = sim.now;
    let payload = "nexus".repeat(128);
    let mut messages = Vec::with_capacity(count);
    for _ in 0..count {
        messages.push(sim.send(0, 4, &payload)?);
    }
    sim.until(2_000, |_| Ok(false))?;
    sim.set_link(2, 3, true)?;
    let mut remaining = messages;
    let mut samples = Vec::with_capacity(count);
    let deadline = started_at + limits.ttl_ms;
    while !remaining.is_empty() && sim.now < deadline {
        sim.step()?;
        if sim.now.is_multiple_of(250) {
            let mut pending = Vec::with_capacity(remaining.len());
            for id in remaining {
                if let Some(time) = sim.node(0)?.delivered_at(id)?
                    && time < deadline
                {
                    samples.push(time - started_at);
                } else {
                    pending.push(id);
                }
            }
            remaining = pending;
        }
    }
    let elapsed = started.elapsed().as_secs_f64();
    let cpu = process_cpu() - cpu_start;
    let delivered = samples.len();
    samples.sort_unstable();
    let percentile = |p: usize| {
        if samples.is_empty() {
            None
        } else {
            samples
                .get((samples.len() * p).div_ceil(100_usize) - 1)
                .copied()
        }
    };
    Ok(Benchmark {
        scenario: "five-node-loss-sweep",
        seed,
        attempted: count,
        delivered,
        expired: count - delivered,
        virtual_p50_ms: percentile(50),
        virtual_p95_ms: percentile(95),
        virtual_p99_ms: percentile(99),
        wall_seconds: elapsed,
        cpu_seconds: cpu,
        cpu_percent: 100.0 * cpu / elapsed,
        peak_rss_kib: kib("/proc/self/status", "VmHWM")?,
        delivered_per_second: delivered as f64 / elapsed,
        delivered_bytes_per_second: (delivered * payload.len()) as f64 / elapsed,
        toolchain: toolchain.to_owned(),
        build_profile: if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        },
        os,
        architecture: std::env::consts::ARCH,
        cpu_model: proc_field("/proc/cpuinfo", "model name")
            .or_else(|_| proc_field("/proc/cpuinfo", "Hardware"))?,
        logical_cpus_visible: std::thread::available_parallelism()?.get(),
        host_memory_kib: kib("/proc/meminfo", "MemTotal")?,
    })
}
