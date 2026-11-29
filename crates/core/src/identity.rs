use anyhow::{Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use libp2p_identity::Keypair;
use serde::{Deserialize, Serialize};

use crate::wire::{Id, digest, public, root};

const CARD_DOMAIN: &[u8] = b"nexus/contact/v1\0";
const PREKEY_DOMAIN: &[u8] = b"nexus/key-package/v1\0";
pub const MAX_KEY_PACKAGE: usize = 4096;

pub(crate) mod blob {
    use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        STANDARD_NO_PAD.decode(encoded).map_err(D::Error::custom)
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContactCard {
    pub root: Id,
    pub mls: Id,
    #[serde(with = "blob")]
    signature: Vec<u8>,
}

impl ContactCard {
    pub fn new(key: &Keypair, mls: Id) -> Result<Self> {
        let root = root(key)?;
        let signature = key.sign(&[CARD_DOMAIN, &root, &mls].concat())?;
        Ok(Self {
            root,
            mls,
            signature,
        })
    }

    pub fn verify(&self) -> Result<()> {
        ensure!(
            self.signature.len() == 64
                && public(self.root)?.verify(
                    &[CARD_DOMAIN, &self.root, &self.mls].concat(),
                    &self.signature
                ),
            "invalid contact card"
        );
        Ok(())
    }

    pub fn fingerprint(&self) -> Id {
        digest(&[CARD_DOMAIN, &self.root, &self.mls].concat())
    }

    pub fn encode(&self) -> String {
        STANDARD_NO_PAD.encode(self.credential())
    }

    pub fn decode(text: &str) -> Result<Self> {
        ensure!(text.trim().len() <= 200, "oversize contact card");
        Self::from_credential(&STANDARD_NO_PAD.decode(text.trim())?)
    }

    pub(crate) fn credential(&self) -> Vec<u8> {
        [&self.root[..], &self.mls, &self.signature].concat()
    }

    pub(crate) fn from_credential(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() == 128, "invalid MLS credential length");
        let card = Self {
            root: bytes[..32].try_into()?,
            mls: bytes[32..64].try_into()?,
            signature: bytes[64..].to_vec(),
        };
        card.verify()?;
        Ok(card)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prekey {
    pub issuer: Id,
    pub intended: Id,
    pub token: Id,
    pub scope: Option<Id>,
    pub expires: u64,
    #[serde(with = "blob")]
    pub package: Vec<u8>,
    #[serde(with = "blob")]
    signature: Vec<u8>,
}

impl Prekey {
    pub(crate) fn new(
        key: &Keypair,
        intended: Id,
        token: Id,
        scope: Option<Id>,
        expires: u64,
        package: Vec<u8>,
    ) -> Result<Self> {
        let mut prekey = Self {
            issuer: root(key)?,
            intended,
            token,
            scope,
            expires,
            package,
            signature: Vec::new(),
        };
        prekey.signature = key.sign(&prekey.signed_bytes())?;
        Ok(prekey)
    }

    pub fn verify(&self, expected: Id, now: u64) -> Result<()> {
        ensure!(
            self.intended == expected && self.issuer != expected,
            "wrong prekey audience"
        );
        ensure!(
            self.expires > now && self.expires <= now.saturating_add(crate::wire::MAX_TTL),
            "invalid prekey lifetime"
        );
        ensure!(
            !self.package.is_empty() && self.package.len() <= MAX_KEY_PACKAGE,
            "invalid prekey length"
        );
        ensure!(
            self.signature.len() == 64
                && public(self.issuer)?.verify(&self.signed_bytes(), &self.signature),
            "invalid prekey signature"
        );
        Ok(())
    }

    fn signed_bytes(&self) -> Vec<u8> {
        let tag = [u8::from(self.scope.is_some())];
        [
            PREKEY_DOMAIN,
            &self.issuer,
            &self.intended,
            &self.token,
            &tag,
            &self.scope.unwrap_or_default(),
            &self.expires.to_be_bytes(),
            &digest(&self.package),
        ]
        .concat()
    }
}
