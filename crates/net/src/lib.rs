use std::{
    collections::{BTreeMap, HashMap},
    io,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder, allow_block_list, connection_limits,
    mdns,
    multiaddr::Protocol,
    noise, request_response,
    swarm::{NetworkBehaviour, SwarmEvent, behaviour::toggle::Toggle, dial_opts::DialOpts},
    tcp, yamux,
};
use nexus_core::{Custody, Id, Node, peer_id, wire::MAX_FRAME};

const PROTOCOL: StreamProtocol = StreamProtocol::new("/nexus/mesh/1");
const MAX_REQUESTS: usize = 32;
const MAX_PER_PEER: usize = 2;

#[derive(Clone, Default)]
struct Codec;

impl request_response::Codec for Codec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = u8;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut request = Vec::new();
        io.take((MAX_FRAME + 1) as u64)
            .read_to_end(&mut request)
            .await?;
        if request.is_empty() || request.len() > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid request size",
            ));
        }
        Ok(request)
    }

    async fn read_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut response = Vec::with_capacity(2);
        io.take(2).read_to_end(&mut response).await?;
        match response.as_slice() {
            [code @ 1..=3] => Ok(*code),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid custody response",
            )),
        }
    }

    async fn write_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        request: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        if request.is_empty() || request.len() > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid request size",
            ));
        }
        io.write_all(&request).await
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        response: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&[response]).await
    }
}

#[expect(
    unreachable_code,
    reason = "The libp2p derive composes two infallible events"
)]
mod composed {
    use super::*;

    #[derive(NetworkBehaviour)]
    pub(super) struct Behaviour {
        pub(super) admission: allow_block_list::Behaviour<allow_block_list::AllowedPeers>,
        pub(super) limits: connection_limits::Behaviour,
        pub(super) mdns: Toggle<mdns::tokio::Behaviour>,
        pub(super) requests: request_response::Behaviour<Codec>,
    }
}

use composed::{Behaviour, BehaviourEvent};

struct Neighbor {
    root: Id,
    configured: Option<Multiaddr>,
    discovered: Vec<Multiaddr>,
    retry: Instant,
    tries: u32,
}

struct InFlight {
    peer: PeerId,
    root: Id,
    frame: Id,
    hops: u8,
}

pub struct Mesh {
    swarm: Swarm<Behaviour>,
    peers: BTreeMap<PeerId, Neighbor>,
    in_flight: HashMap<request_response::OutboundRequestId, InFlight>,
    inbound_rates: HashMap<PeerId, (Instant, u16)>,
}

pub fn address_for(root: Id, value: &str) -> Result<Multiaddr> {
    let addr: Multiaddr = value.parse()?;
    let mut layers = addr.iter();
    ensure!(
        matches!(layers.next(), Some(Protocol::Ip4(_) | Protocol::Ip6(_))),
        "expected an IP multiaddress"
    );
    match layers.next() {
        Some(Protocol::Tcp(port)) if port > 0 => {}
        Some(Protocol::Udp(port)) if port > 0 && layers.next() == Some(Protocol::QuicV1) => {}
        _ => anyhow::bail!("expected a TCP or QUIC address with a nonzero port"),
    }
    if let Some(protocol) = layers.next() {
        ensure!(
            protocol == Protocol::P2p(peer_id(root)?) && layers.next().is_none(),
            "multiaddress peer mismatch"
        );
    }
    Ok(addr)
}

impl Mesh {
    pub fn open(node: &Node, tcp_listen: &str, quic_listen: &str, lan: bool) -> Result<Self> {
        let key = node.transport_key();
        let local_peer = key.public().to_peer_id();
        let mdns = if lan {
            Some(mdns::tokio::Behaviour::new(
                mdns::Config::default(),
                local_peer,
            )?)
        } else {
            None
        };
        let limits = connection_limits::ConnectionLimits::default()
            .with_max_pending_incoming(Some(16))
            .with_max_pending_outgoing(Some(16))
            .with_max_established_incoming(Some(32))
            .with_max_established_outgoing(Some(32))
            .with_max_established(Some(32))
            .with_max_established_per_peer(Some(2));
        let behaviour = Behaviour {
            admission: allow_block_list::Behaviour::default(),
            limits: connection_limits::Behaviour::new(limits),
            mdns: Toggle::from(mdns),
            requests: request_response::Behaviour::new(
                [(PROTOCOL, request_response::ProtocolSupport::Full)],
                request_response::Config::default()
                    .with_request_timeout(Duration::from_secs(8))
                    .with_max_concurrent_streams(32),
            ),
        };
        let swarm = SwarmBuilder::with_existing_identity(key)
            .with_tokio()
            .with_tcp(
                tcp::Config::default().nodelay(true),
                noise::Config::new,
                yamux::Config::default,
            )?
            .with_quic()
            .with_behaviour(|_| behaviour)?
            .with_swarm_config(|config| {
                config
                    .with_idle_connection_timeout(Duration::from_secs(600))
                    .with_max_negotiating_inbound_streams(16)
                    .with_per_connection_event_buffer_size(16)
            })
            .build();
        let mut mesh = Self {
            swarm,
            peers: BTreeMap::new(),
            in_flight: HashMap::new(),
            inbound_rates: HashMap::new(),
        };
        mesh.refresh(node)?;
        mesh.swarm.listen_on(tcp_listen.parse()?)?;
        mesh.swarm.listen_on(quic_listen.parse()?)?;
        Ok(mesh)
    }

    pub fn refresh(&mut self, node: &Node) -> Result<()> {
        let config: BTreeMap<_, _> = node
            .neighbors()?
            .into_iter()
            .map(|(root, text)| -> Result<_> {
                let addr = text.map(|text| address_for(root, &text)).transpose()?;
                Ok((peer_id(root)?, (root, addr)))
            })
            .collect::<Result<_>>()?;
        let removed: Vec<_> = self
            .peers
            .keys()
            .filter(|peer| !config.contains_key(peer))
            .copied()
            .collect();
        for peer in removed {
            self.swarm.behaviour_mut().admission.disallow_peer(peer);
            self.peers.remove(&peer);
            self.inbound_rates.remove(&peer);
            self.in_flight.retain(|_, flight| flight.peer != peer);
        }
        for (peer, (root, address)) in config {
            self.swarm.behaviour_mut().admission.allow_peer(peer);
            let details = self.peers.entry(peer).or_insert_with(|| Neighbor {
                root,
                configured: None,
                discovered: Vec::new(),
                retry: Instant::now(),
                tries: 0,
            });
            if details.configured != address {
                details.configured = address;
                details.retry = Instant::now();
                details.tries = 0;
            }
        }
        Ok(())
    }

    pub fn topology(&self) -> Vec<(String, bool, Vec<String>)> {
        self.peers
            .iter()
            .map(|(peer, entry)| {
                let addresses = entry
                    .configured
                    .iter()
                    .chain(&entry.discovered)
                    .map(ToString::to_string)
                    .collect();
                (peer.to_string(), self.swarm.is_connected(peer), addresses)
            })
            .collect()
    }

    pub fn listeners(&self) -> Vec<String> {
        self.swarm.listeners().map(ToString::to_string).collect()
    }

    pub fn pump(&mut self, node: &mut Node, now: u64) -> Result<()> {
        let clock = Instant::now();
        for (&peer, entry) in &mut self.peers {
            if !self.swarm.is_connected(&peer) {
                if entry.retry <= clock {
                    let addresses: Vec<_> = entry
                        .configured
                        .iter()
                        .chain(&entry.discovered)
                        .cloned()
                        .collect();
                    if !addresses.is_empty() {
                        let _ = self
                            .swarm
                            .dial(DialOpts::peer_id(peer).addresses(addresses).build());
                        entry.retry = clock + Duration::from_millis(500 << entry.tries.min(6));
                        entry.tries = entry.tries.saturating_add(1);
                    }
                }
                continue;
            }
            let used = self
                .in_flight
                .values()
                .filter(|flight| flight.peer == peer)
                .count();
            let slots = MAX_PER_PEER
                .saturating_sub(used)
                .min(MAX_REQUESTS.saturating_sub(self.in_flight.len()));
            if slots == 0 {
                continue;
            }
            for outgoing in node.next_for(entry.root, now, slots)? {
                let request = self
                    .swarm
                    .behaviour_mut()
                    .requests
                    .send_request(&peer, outgoing.bytes);
                self.in_flight.insert(
                    request,
                    InFlight {
                        peer,
                        root: entry.root,
                        frame: outgoing.id,
                        hops: outgoing.hops,
                    },
                );
            }
        }
        Ok(())
    }

    pub async fn step(&mut self, node: &mut Node, now: impl FnOnce() -> u64) -> Result<()> {
        let event = self.swarm.next().await.context("mesh swarm closed")?;
        match event {
            SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                if let Some(entry) = self.peers.get_mut(&peer_id) {
                    entry.tries = 0;
                    node.reconnect(entry.root)?;
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Discovered(entries))) => {
                for (peer, address) in entries {
                    self.discovered(peer, address);
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Expired(entries))) => {
                for (peer, address) in entries {
                    if let Some(entry) = self.peers.get_mut(&peer) {
                        entry.discovered.retain(|known| *known != address);
                    }
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Requests(request_response::Event::Message {
                peer,
                message,
                ..
            })) => match message {
                request_response::Message::Request {
                    request, channel, ..
                } => {
                    let mut status = Custody::Rejected;
                    if let Some(root) = self.peers.get(&peer).map(|entry| entry.root) {
                        status = if self.allow_request(peer) {
                            node.receive(root, &request, now()).unwrap_or(Custody::Busy)
                        } else {
                            Custody::Busy
                        };
                    }
                    let _ = self
                        .swarm
                        .behaviour_mut()
                        .requests
                        .send_response(channel, status as u8);
                }
                request_response::Message::Response {
                    request_id,
                    response,
                } => {
                    if let Some(flight) = self.in_flight.remove(&request_id)
                        && flight.peer == peer
                    {
                        node.custody(flight.root, flight.frame, flight.hops, response.try_into()?)?;
                    }
                }
            },
            SwarmEvent::Behaviour(BehaviourEvent::Requests(
                request_response::Event::OutboundFailure { request_id, .. },
            )) => {
                self.in_flight.remove(&request_id);
            }
            SwarmEvent::ListenerError { error, .. } => return Err(error.into()),
            SwarmEvent::ListenerClosed {
                reason: Err(error), ..
            } => return Err(error.into()),
            _ => {}
        }
        Ok(())
    }

    fn allow_request(&mut self, peer: PeerId) -> bool {
        let now = Instant::now();
        let (since, count) = self.inbound_rates.entry(peer).or_insert((now, 0));
        if now.duration_since(*since) >= Duration::from_secs(1) {
            *since = now;
            *count = 0;
        }
        if *count >= 64 {
            return false;
        }
        *count += 1;
        true
    }

    fn discovered(&mut self, peer: PeerId, address: Multiaddr) {
        if let Some(entry) = self.peers.get_mut(&peer) {
            if entry.discovered.contains(&address) {
                return;
            }
            if entry.discovered.len() < 4 && address_for(entry.root, &address.to_string()).is_ok() {
                entry.discovered.push(address);
                entry.retry = Instant::now();
                return;
            }
        }
        if let Some(discovery) = self.swarm.behaviour_mut().mdns.as_mut() {
            #[expect(
                deprecated,
                reason = "Discard rejected entries from the discovery cache"
            )]
            discovery.expire_node(&peer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core::Limits;

    #[tokio::test]
    async fn discovery_only_adds_addresses_for_approved_peers() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut local = Node::open(
            &temp.path().join("local"),
            "discovery-test-password",
            Limits::default(),
        )?;
        let remote = Node::open(
            &temp.path().join("remote"),
            "discovery-test-password",
            Limits::default(),
        )?;
        let remote_peer = peer_id(remote.id())?;
        let address: Multiaddr = "/ip4/127.0.0.1/tcp/40100".parse()?;
        let mut mesh = Mesh::open(
            &local,
            "/ip4/127.0.0.1/tcp/0",
            "/ip4/127.0.0.1/udp/0/quic-v1",
            false,
        )?;
        mesh.discovered(remote_peer, address.clone());
        assert!(mesh.topology().is_empty());
        local.approve_neighbor(remote.id(), None)?;
        mesh.refresh(&local)?;
        mesh.discovered(remote_peer, address.clone());
        mesh.discovered(remote_peer, address.clone());
        assert_eq!(mesh.topology()[0].2, vec![address.to_string()]);
        Ok(())
    }
}
