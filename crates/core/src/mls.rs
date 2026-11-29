use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use openmls::{group::PastEpochDeletionPolicy, prelude::*};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::{OpenMlsProvider, storage::StorageProvider};
use rusqlite::Connection;
use serde::{Serialize, de::DeserializeOwned};
use tls_codec::{Deserialize as _, Serialize as _};

use crate::{Id, identity::ContactCard};

pub const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
pub const MAX_MEMBERS: usize = 32;

#[derive(Default)]
pub struct Json;

impl Codec for Json {
    type Error = serde_json::Error;

    fn to_vec<T: Serialize>(value: &T) -> std::result::Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> std::result::Result<T, Self::Error> {
        serde_json::from_slice(bytes)
    }
}

pub struct Provider<'a> {
    crypto: RustCrypto,
    storage: SqliteStorageProvider<Json, &'a Connection>,
}

impl<'a> Provider<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self {
            crypto: RustCrypto::default(),
            storage: SqliteStorageProvider::new(conn),
        }
    }
}

impl<'a> OpenMlsProvider for Provider<'a> {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = SqliteStorageProvider<Json, &'a Connection>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

pub fn migrate(conn: &mut Connection) -> Result<()> {
    SqliteStorageProvider::<Json, _>::new(conn).run_migrations()?;
    Ok(())
}

fn credential(card: &ContactCard) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(card.credential()).into(),
        signature_key: card.mls.to_vec().into(),
    }
}

pub fn card(credential: &Credential) -> Result<ContactCard> {
    ensure!(
        credential.credential_type() == CredentialType::Basic,
        "unsupported MLS credential"
    );
    ContactCard::from_credential(credential.serialized_content())
}

pub fn make_package(
    provider: &Provider<'_>,
    signer: &SignatureKeyPair,
    local: &ContactCard,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let package = KeyPackage::builder().build(SUITE, provider, signer, credential(local))?;
    let package = package.key_package();
    Ok((
        package.tls_serialize_detached()?,
        package
            .hash_ref(provider.crypto())?
            .tls_serialize_detached()?,
    ))
}

pub fn delete_package(provider: &Provider<'_>, key_ref: &[u8]) -> Result<()> {
    let key_ref = KeyPackageRef::tls_deserialize_exact(key_ref)?;
    provider.storage().delete_key_package(&key_ref)?;
    Ok(())
}

pub fn verify_package(
    provider: &Provider<'_>,
    bytes: &[u8],
    expected: &ContactCard,
) -> Result<KeyPackage> {
    let package = KeyPackageIn::tls_deserialize_exact(bytes)?
        .validate(provider.crypto(), ProtocolVersion::Mls10)?;
    ensure!(package.ciphersuite() == SUITE, "wrong MLS ciphersuite");
    let leaf = package.leaf_node();
    ensure!(
        card(leaf.credential())? == *expected,
        "key package identity mismatch"
    );
    ensure!(
        leaf.signature_key().as_slice() == expected.mls,
        "key package signing key mismatch"
    );
    Ok(package)
}

pub fn create(
    provider: &Provider<'_>,
    signer: &SignatureKeyPair,
    local: &ContactCard,
    id: Id,
) -> Result<MlsGroup> {
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .set_past_epoch_deletion_policy(PastEpochDeletionPolicy::MaxEpochs(2))
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(128, 1_024))
        .build();
    Ok(MlsGroup::new_with_group_id(
        provider,
        signer,
        &config,
        GroupId::from_slice(&id),
        credential(local),
    )?)
}

pub fn load(provider: &Provider<'_>, id: Id) -> Result<Option<MlsGroup>> {
    Ok(MlsGroup::load(
        provider.storage(),
        &GroupId::from_slice(&id),
    )?)
}

pub fn enter(
    provider: &Provider<'_>,
    bytes: &[u8],
    expected_id: Id,
    key_ref: &[u8],
    author: &ContactCard,
) -> Result<MlsGroup> {
    let config = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .set_past_epoch_deletion_policy(PastEpochDeletionPolicy::MaxEpochs(2))
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(128, 1_024))
        .build();
    let welcome = match MlsMessageIn::tls_deserialize_exact(bytes)?.extract() {
        MlsMessageBodyIn::Welcome(welcome) => welcome,
        _ => anyhow::bail!("expected MLS Welcome"),
    };
    let [secrets] = welcome.secrets() else {
        anyhow::bail!("expected one Welcome recipient");
    };
    ensure!(
        secrets.new_member() == KeyPackageRef::tls_deserialize_exact(key_ref)?,
        "Welcome used a different key package"
    );
    let staged = StagedWelcome::new_from_welcome(provider, &config, welcome, None)?;
    let sender = staged.welcome_sender()?;
    ensure!(
        card(sender.credential())? == *author && sender.signature_key().as_slice() == author.mls,
        "Welcome author mismatch"
    );
    ensure!(
        staged.group_context().group_id().as_slice() == expected_id,
        "unexpected MLS group"
    );
    let group = staged.into_group(provider)?;
    ensure!(group.ciphersuite() == SUITE, "wrong MLS ciphersuite");
    Ok(group)
}

pub fn roster(group: &MlsGroup) -> Result<BTreeMap<Id, (ContactCard, LeafNodeIndex)>> {
    let mut result = BTreeMap::new();
    for member in group.members() {
        let card = card(&member.credential)?;
        ensure!(member.signature_key == card.mls, "unbound MLS leaf");
        ensure!(
            result.insert(card.root, (card, member.index)).is_none(),
            "duplicate MLS identity"
        );
        ensure!(result.len() <= MAX_MEMBERS, "group member limit");
    }
    Ok(result)
}

pub fn require_roster_member(group: &MlsGroup, expected: &ContactCard) -> Result<()> {
    let roster = roster(group)?;
    let (actual, _) = roster
        .get(&expected.root)
        .context("missing roster identity")?;
    ensure!(actual == expected, "roster identity changed");
    Ok(())
}

pub fn ciphertext(
    provider: &Provider<'_>,
    signer: &SignatureKeyPair,
    group: &mut MlsGroup,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    Ok(group
        .create_message(provider, signer, bytes)?
        .tls_serialize_detached()?)
}

pub fn protocol(bytes: &[u8]) -> Result<ProtocolMessage> {
    Ok(MlsMessageIn::tls_deserialize_exact(bytes)?.try_into_protocol_message()?)
}
