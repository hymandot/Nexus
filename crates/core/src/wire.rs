use anyhow::{Context, Result, ensure};
use libp2p_identity::{Keypair, PeerId, PublicKey, ed25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub type Id = [u8; 32];

pub const MAX_FRAME: usize = 128 * 1024;
pub const MAX_TTL: u64 = 30 * 86_400_000;
pub const MAX_HOPS: u8 = 16;
const CLOCK_SKEW: u64 = 300_000;
const HEADER: usize = 101;
const OVERHEAD: usize = HEADER + 65;
const DOMAIN: &[u8] = b"nexus/mesh/envelope/v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Kind {
    Bootstrap = 0,
    Mls = 1,
    Chunk = 2,
    Receipt = 3,
    Commit = 4,
}

impl TryFrom<u8> for Kind {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Bootstrap),
            1 => Ok(Self::Mls),
            2 => Ok(Self::Chunk),
            3 => Ok(Self::Receipt),
            4 => Ok(Self::Commit),
            _ => anyhow::bail!("invalid envelope kind"),
        }
    }
}

#[derive(Clone)]
pub struct Frame {
    pub origin: Id,
    pub destination: Id,
    pub created: u64,
    pub expires: u64,
    pub max_hops: u8,
    pub hops: u8,
    pub kind: Kind,
    pub payload: Vec<u8>,
    nonce: [u8; 16],
    signature: [u8; 64],
}

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|error| anyhow::anyhow!("OS entropy: {error}"))?;
    Ok(bytes)
}

pub fn digest(data: &[u8]) -> Id {
    Sha256::digest(data).into()
}

pub fn root(key: &Keypair) -> Result<Id> {
    Ok(key.public().try_into_ed25519()?.to_bytes())
}

pub fn public(id: Id) -> Result<PublicKey> {
    Ok(ed25519::PublicKey::try_from_bytes(&id)?.into())
}

pub fn peer_id(id: Id) -> Result<PeerId> {
    Ok(public(id)?.to_peer_id())
}

pub fn parse_id(s: &str) -> Result<Id> {
    let mut id = [0; 32];
    hex::decode_to_slice(s, &mut id).context("expected a 64-character ID")?;
    Ok(id)
}

impl Frame {
    pub fn new(
        key: &Keypair,
        destination: Id,
        now: u64,
        expires: u64,
        max_hops: u8,
        kind: Kind,
        payload: Vec<u8>,
    ) -> Result<Self> {
        let mut frame = Self {
            origin: root(key)?,
            destination,
            created: now,
            expires,
            max_hops,
            hops: 0,
            kind,
            payload,
            nonce: random()?,
            signature: [0; 64],
        };
        frame.validate_fields(now)?;
        let signature = key.sign(&frame.signing_bytes())?;
        frame.signature.copy_from_slice(&signature);
        Ok(frame)
    }

    pub fn id(&self) -> Id {
        digest(&self.signing_bytes())
    }

    pub fn forward(&self, hops: u8) -> Result<Vec<u8>> {
        ensure!(hops > 0 && hops <= self.max_hops, "hop limit");
        Ok(self.encode(hops))
    }

    pub fn stored_bytes(&self) -> Vec<u8> {
        self.encode(self.hops)
    }

    fn header(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HEADER);
        buf.extend_from_slice(b"NX1");
        buf.push(self.kind as u8);
        buf.extend_from_slice(&self.origin);
        buf.extend_from_slice(&self.destination);
        buf.extend_from_slice(&self.created.to_be_bytes());
        buf.extend_from_slice(&self.expires.to_be_bytes());
        buf.push(self.max_hops);
        buf.extend_from_slice(&self.nonce);
        buf
    }

    fn signing_bytes(&self) -> Vec<u8> {
        [DOMAIN, &self.header(), &digest(&self.payload)].concat()
    }

    fn encode(&self, hops: u8) -> Vec<u8> {
        let mut buf = self.header();
        buf.push(hops);
        buf.extend_from_slice(&self.signature);
        buf.extend_from_slice(&self.payload);
        buf
    }

    fn validate_fields(&self, now: u64) -> Result<()> {
        ensure!(self.origin != self.destination, "invalid destination");
        ensure!(self.max_hops > 0 && self.max_hops <= MAX_HOPS, "hop limit");
        ensure!(self.hops <= self.max_hops, "hop limit");
        ensure!(
            self.payload.len() <= MAX_FRAME - OVERHEAD,
            "oversize payload"
        );
        ensure!(
            self.created <= now.saturating_add(CLOCK_SKEW),
            "future creation time"
        );
        ensure!(
            self.expires > now && self.expires > self.created,
            "expired envelope"
        );
        ensure!(self.expires - self.created <= MAX_TTL, "excessive lifetime");
        Ok(())
    }

    pub fn decode(bytes: &[u8], now: u64) -> Result<Self> {
        ensure!(
            (OVERHEAD..=MAX_FRAME).contains(&bytes.len()),
            "invalid frame length"
        );
        ensure!(&bytes[..3] == b"NX1", "unsupported envelope version");
        let frame = Self {
            kind: bytes[3].try_into()?,
            origin: bytes[4..36].try_into()?,
            destination: bytes[36..68].try_into()?,
            created: u64::from_be_bytes(bytes[68..76].try_into()?),
            expires: u64::from_be_bytes(bytes[76..84].try_into()?),
            max_hops: bytes[84],
            nonce: bytes[85..101].try_into()?,
            hops: bytes[101],
            signature: bytes[102..166].try_into()?,
            payload: bytes[166..].to_vec(),
        };
        frame.validate_fields(now)?;
        ensure!(
            public(frame.origin)?.verify(&frame.signing_bytes(), &frame.signature),
            "invalid envelope signature"
        );
        Ok(frame)
    }
}
