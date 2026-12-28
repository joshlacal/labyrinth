//! Workstream D Lane D-3 (`labyrinth` + `labyrinth-protocol`):
//!
//! 1. Shared `0xFF02` `PartridgeEpochFloorExt` 58-byte codec + domain-separated helpers
//! 2. Proposal §1b — MLS-Transcript-Bound `AES-256-DNDK-GCM` v6 AAD + v4/v5 compat
//! 3. Proposal §2 — GGM Binary Puncturable `GgmBucket` & `VaultKeyTable` math proof
//! 4. Proposal §2 — Explicit User-Triggered Hard Shred ("Vault Bleed") end-to-end

#[path = "support/lexicon.rs"]
mod lexicon;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::client::{Backends, CompositeDirectory, Labyrinth, MessageSource, SystemClock};
use labyrinth::device::DeviceSecrets;
use labyrinth::epoch::{
    BackwardStep, EpochRecord, backward_chain, open_genesis, open_hard_shred_epoch, open_next,
    space_epoch_id, step_backward, walk_back,
};
use labyrinth::mek::Mek;
use labyrinth::message::{
    ArchivedReceipt, CIPHER_VERSION_SENDER_MLS_BOUND, MlsTranscriptBinding,
    OriginalSenderArchiveAttestation, SealedMessage, mls_bound_sender_aad, open_sender,
    open_sender_committed_with_binding, open_sender_with_binding, seal_sender,
    seal_sender_committed, seal_sender_mls_bound, sequencer_receipt_hash,
};
use labyrinth::protocol::leaf_extension::{
    MAX_EPOCH_FLOOR, PARTRIDGE_EPOCH_FLOOR_EXTENSION_LEN, PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
    PARTRIDGE_EPOCH_FLOOR_EXTENSION_VERSION, PartridgeEpochFloorExt,
    derive_partridge_epoch_pk_hash, derive_partridge_genesis_id,
};
use labyrinth::protocol::receipt::{
    SequencerReceiptPayload, compute_archive_commitment, expected_receipt_key_id,
    sign_sequencer_receipt,
};
use labyrinth::protocol::{ProtocolError, verify_epoch_public_chain};
use labyrinth::records::{Epoch, datetime_from_ms, nsid};
use labyrinth::recovery_share::{RecoveryShare, RecoveryShares, ShareStore, fetch_verifier};
use labyrinth::sign::{Ed25519Transport, TransportSigner as _};
use labyrinth::store::space::host::MemorySpaceHost;
use labyrinth::store::space::{SpaceMailboxStore, SpaceRef, SpaceThreadStore};
use labyrinth::store::{
    MailboxStore as _, MemberDeviceKey, MemoryBackend, SequencerReceiptKey, TimeRange,
};
use labyrinth::vault_key_table::{
    GGM_BUCKET_CAPACITY, GGM_DEPTH, GgmBucket, VaultKeyTable, ingested_mek_key,
};
use labyrinth::virtual_device::Mechanism;
use p256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};

const SEQUENCER_DID: &str = "did:web:mls.catbird.blue";
const ALICE_DID: &str = "did:plc:aliceworkd";
const BOB_DID: &str = "did:plc:bobworkd";
const ALICE_DEV_ID: &str = "11111111-2222-3333-4444-555555555555";
const CONVO_V6: &str = "aaaaaaaa-0000-4000-8000-000000000001";
const THREAD_KEEP: &str = "bbbbbbbb-0000-4000-8000-000000000001";
const THREAD_SHRED: &str = "bbbbbbbb-0000-4000-8000-000000000002";
const THREAD_OWNER: &str = "bbbbbbbb-0000-4000-8000-000000000003";

fn transport(seed: u8) -> Ed25519Transport {
    Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
}

fn sequencer_keys() -> (SigningKey, SequencerReceiptKey) {
    let sk = SigningKey::from_bytes((&[0x5Au8; 32]).into()).expect("valid p256 sk");
    let pk_sec1 = sk
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .to_vec();
    (
        sk,
        SequencerReceiptKey {
            did: SEQUENCER_DID.to_owned(),
            public_key_sec1: pk_sec1,
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn make_archived_receipt(
    seq_sk: &SigningKey,
    sender_did: &str,
    sender_dev_id: &str,
    sender_transport: &Ed25519Transport,
    thread_id: &str,
    group_id: &[u8],
    message_id: &str,
    seq: u64,
    epoch: u64,
    frame_nonce: &[u8; 32],
    frame: &[u8],
) -> ArchivedReceipt {
    let commitment = compute_archive_commitment(frame_nonce, frame);
    let payload = SequencerReceiptPayload {
        sequencer_did: SEQUENCER_DID.to_owned(),
        conversation_id: thread_id.to_owned(),
        group_id: group_id.to_vec(),
        epoch,
        sender_device_did_url: format!("{sender_did}#{sender_dev_id}"),
        entry_id: format!("entry-{seq}"),
        archive_commitment: commitment,
        seq,
        issued_at_ms: 1_791_181_727_000 + (seq as i64) * 1_000,
    };
    let key_id = expected_receipt_key_id(SEQUENCER_DID);
    let signed = sign_sequencer_receipt(seq_sk, &key_id, &payload).expect("sign sequencer receipt");
    let attestation = OriginalSenderArchiveAttestation::sign(
        sender_did.to_owned(),
        sender_dev_id.to_owned(),
        thread_id,
        message_id,
        &commitment,
        sender_transport,
    );
    ArchivedReceipt {
        signed,
        generation: 1,
        original_sender_attestation: attestation,
    }
}

type ShareEntryMap = BTreeMap<[u8; 16], (RecoveryShare, [u8; 32])>;

/// In-memory erasable V3 recovery share store verifying fetch tokens cleanly.
#[derive(Clone, Default)]
struct MemoryShareStore {
    did: String,
    shares: Arc<Mutex<ShareEntryMap>>,
}

impl MemoryShareStore {
    fn new(did: &str) -> Self {
        Self {
            did: did.to_owned(),
            shares: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn count(&self) -> usize {
        self.shares.lock().unwrap().len()
    }

    fn has_share(&self, vdevice_id: &[u8; 16]) -> bool {
        self.shares.lock().unwrap().contains_key(vdevice_id)
    }
}

#[async_trait::async_trait]
impl ShareStore for MemoryShareStore {
    async fn put_share(
        &self,
        vdevice_id: &[u8; 16],
        share: &RecoveryShare,
        verifier: &[u8; 32],
        _mechanism: Mechanism,
    ) -> labyrinth::Result<()> {
        self.shares
            .lock()
            .unwrap()
            .insert(*vdevice_id, (share.clone(), *verifier));
        Ok(())
    }

    async fn get_share(
        &self,
        vdevice_id: &[u8; 16],
        fetch_token: &[u8; 32],
    ) -> labyrinth::Result<Option<RecoveryShare>> {
        let map = self.shares.lock().unwrap();
        let Some((share, stored_verifier)) = map.get(vdevice_id) else {
            return Ok(None);
        };
        let computed = fetch_verifier(&self.did, vdevice_id, fetch_token);
        if computed != *stored_verifier {
            return Ok(None);
        }
        Ok(Some(share.clone()))
    }

    async fn delete_share(&self, vdevice_id: &[u8; 16]) -> labyrinth::Result<()> {
        self.shares.lock().unwrap().remove(vdevice_id);
        Ok(())
    }
}

fn space_backends_multi(
    did: &str,
    net: &MemoryBackend,
    host: &MemorySpaceHost,
    thread_spaces: &[(&str, &SpaceRef)],
) -> Backends {
    let mb_space = SpaceRef::parse(&format!(
        "at:space/{did}/blue.catbird.partridge.mailbox/self"
    ))
    .unwrap();
    let mailbox = SpaceMailboxStore::new(host.client(did), mb_space, did.to_owned())
        .with_key_publisher(Box::new(net.pds_publisher(did)));
    let mut threads = SpaceThreadStore::new(host.client(did), did.to_owned());
    for (tid, space) in thread_spaces {
        threads.register_thread_space(tid, (*space).clone());
    }
    let directory =
        CompositeDirectory::new(Box::new(net.directory()), Box::new(net.ds_directory()));
    Backends {
        mailbox: Box::new(mailbox),
        threads: Box::new(threads),
        directory: Box::new(directory),
        publishers: vec![Box::new(net.ds_publisher(did))],
        clock: Box::new(SystemClock),
    }
}

// =========================================================================
// 1. Shared 0xFF02 PartridgeEpochFloorExt Codec (labyrinth-protocol)
// =========================================================================

#[test]
fn leaf_extension_0xff02_wire_format_and_validation() {
    assert_eq!(PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE, 0xFF02);
    assert_eq!(PARTRIDGE_EPOCH_FLOOR_EXTENSION_VERSION, 1);
    assert_eq!(PARTRIDGE_EPOCH_FLOOR_EXTENSION_LEN, 58);
    assert_eq!(MAX_EPOCH_FLOOR, 9_007_199_254_740_991);

    // Independent SHA-256 domain-separation verification for genesis_id and epoch_pk_hash.
    let epoch0_head = [0x11u8; 32];
    let hawk_pk = [0x22u8; 64];

    let genesis_id = derive_partridge_genesis_id(&epoch0_head);
    let mut expected_gid_hasher = Sha256::new();
    expected_gid_hasher.update(b"partridge.genesis-id.v1\0");
    expected_gid_hasher.update(epoch0_head);
    assert_eq!(&genesis_id[..], &expected_gid_hasher.finalize()[..16]);
    assert_eq!(genesis_id, derive_partridge_genesis_id(&epoch0_head));

    let epoch_pk_hash = derive_partridge_epoch_pk_hash(&hawk_pk);
    let mut expected_pk_hasher = Sha256::new();
    expected_pk_hasher.update(b"partridge.epoch-pk-hash.v1\0");
    expected_pk_hasher.update(hawk_pk);
    assert_eq!(
        epoch_pk_hash.as_slice(),
        expected_pk_hasher.finalize().as_slice()
    );
    assert_eq!(epoch_pk_hash, derive_partridge_epoch_pk_hash(&hawk_pk));
    assert_ne!(&genesis_id[..], &epoch_pk_hash[..16]);

    // Roundtrip at floor = 0, ordinary floor, and MAX_EPOCH_FLOOR.
    for floor in [0u64, 1, 42, MAX_EPOCH_FLOOR] {
        let ext = PartridgeEpochFloorExt::from_epoch_material(&epoch0_head, floor, &hawk_pk)
            .expect("construct valid 0xFF02 extension");
        let wire = ext.encode().expect("encode valid 0xFF02 extension");
        assert_eq!(wire.len(), 58);
        assert_eq!(&wire[0..2], &1u16.to_be_bytes());
        assert_eq!(&wire[2..18], &genesis_id);
        assert_eq!(&wire[18..26], &floor.to_be_bytes());
        assert_eq!(&wire[26..58], &epoch_pk_hash);
        let decoded = PartridgeEpochFloorExt::decode(&wire).expect("decode valid 0xFF02");
        assert_eq!(decoded, ext);
    }

    // Reject wrong lengths.
    let valid_wire = PartridgeEpochFloorExt {
        genesis_id,
        epoch_floor: 7,
        epoch_pk_hash,
    }
    .encode()
    .unwrap();
    for bad in [
        &[][..],
        &valid_wire[..57],
        &{
            let mut v = valid_wire.to_vec();
            v.push(0);
            v
        }[..],
    ] {
        assert!(matches!(
            PartridgeEpochFloorExt::decode(bad),
            Err(ProtocolError::MalformedLeafExtension(_))
        ));
    }

    // Reject wrong versions (0, 2, 0xFFFF).
    for bad_ver in [0u16, 2, u16::MAX] {
        let mut wire = valid_wire;
        wire[0..2].copy_from_slice(&bad_ver.to_be_bytes());
        assert!(matches!(
            PartridgeEpochFloorExt::decode(&wire),
            Err(ProtocolError::MalformedLeafExtension(_))
        ));
    }

    // Reject epoch_floor > MAX_EPOCH_FLOOR on both encode and decode.
    for overflow in [MAX_EPOCH_FLOOR + 1, u64::MAX] {
        let bad_ext = PartridgeEpochFloorExt {
            genesis_id,
            epoch_floor: overflow,
            epoch_pk_hash,
        };
        assert!(matches!(
            bad_ext.encode(),
            Err(ProtocolError::MalformedLeafExtension(_))
        ));
        let mut wire = valid_wire;
        wire[18..26].copy_from_slice(&overflow.to_be_bytes());
        assert!(matches!(
            PartridgeEpochFloorExt::decode(&wire),
            Err(ProtocolError::MalformedLeafExtension(_))
        ));
    }
}

// =========================================================================
// 2. Proposal §1b — MLS-Transcript-Bound AES-256-DNDK-GCM v6 AAD + v4/v5 compat
// =========================================================================

#[test]
fn v6_mls_bound_dndk_gcm_rejects_every_single_field_tamper() {
    assert_eq!(CIPHER_VERSION_SENDER_MLS_BOUND, 6);

    let (seq_sk, _seq_pk) = sequencer_keys();
    let alice_t = transport(11);
    let frame_nonce = [0xA5u8; 32];
    let payload = b"v6 mls-transcript-bound secret payload";
    let message_id = "msg-v6-0001";
    let timestamp = 1_791_181_728_000u64;
    let space_uri = format!("at:space/{ALICE_DID}/blue.catbird.partridge.conversation/{CONVO_V6}");
    let mls_group_id = [0x44u8; 32].to_vec();

    let receipt = make_archived_receipt(
        &seq_sk,
        ALICE_DID,
        ALICE_DEV_ID,
        &alice_t,
        CONVO_V6,
        &mls_group_id,
        message_id,
        1,
        12,
        &frame_nonce,
        payload,
    );
    let binding = MlsTranscriptBinding::from_receipt(space_uri.clone(), &receipt)
        .expect("construct binding from receipt");

    assert_eq!(binding.space_uri, space_uri);
    assert_eq!(binding.mls_group_id, mls_group_id);
    assert_eq!(binding.mls_epoch, 12);
    assert_eq!(binding.sender_did, ALICE_DID);
    assert_eq!(binding.sender_leaf_ed25519, alice_t.transport_public_key());
    assert_eq!(
        binding.sequencer_receipt_hash,
        sequencer_receipt_hash(&receipt.signed)
    );

    let mek = Mek::generate(&[[0x33u8; 32]]).unwrap();
    // Verify canonical v6 AAD contains domain tag + canonical DAG-CBOR binding.
    let aad_bytes = mls_bound_sender_aad(
        mek.id(),
        message_id,
        &alice_t.transport_public_key(),
        CONVO_V6,
        timestamp,
        &binding,
    )
    .unwrap();
    let binding_cbor = binding.canonical_cbor().unwrap();
    assert!(
        aad_bytes
            .windows(binding_cbor.len())
            .any(|w| w == binding_cbor.as_slice())
    );
    let sealed = seal_sender_mls_bound(
        &mek,
        CONVO_V6,
        message_id,
        timestamp,
        &frame_nonce,
        payload,
        &receipt,
        &binding,
        &alice_t,
    )
    .expect("seal v6");

    // Outer wire byte at offset 64 is CIPHER_VERSION_SENDER_MLS_BOUND == 6.
    assert_eq!(
        sealed.signed_enc_message[64],
        CIPHER_VERSION_SENDER_MLS_BOUND
    );

    // Clean roundtrip through both `open_sender_committed_with_binding` and `open_sender_with_binding`.
    let (got_nonce, got_pt, got_binding) =
        open_sender_committed_with_binding(&sealed, CONVO_V6, &mek, Some(space_uri.as_str()))
            .expect("open v6 committed");
    assert_eq!(got_nonce, frame_nonce);
    assert_eq!(got_pt, payload);
    assert_eq!(got_binding.as_ref(), Some(&binding));

    let (got_pt2, got_binding2) =
        open_sender_with_binding(&sealed, CONVO_V6, &mek, Some(space_uri.as_str())).unwrap();
    let expected_raw_pt = [frame_nonce.as_slice(), payload.as_slice()].concat();
    assert_eq!(got_pt2, expected_raw_pt);
    assert_eq!(got_binding2.as_ref(), Some(&binding));

    // Helper that rewrites the v6 binding prefix inside `signed_enc_message` and
    // re-signs the outer Ed25519 transport signature with the real domain prefix —
    // guaranteeing that the outer Ed25519 signature PASSES and proving that
    // AES-256-DNDK-GCM v6 AAD itself catches every single field tamper with Error::Decrypt!
    const SIG_PREFIX: &[u8] = b"minos.unstructured_signature.message:";
    let reframe_with_binding = |tampered: &MlsTranscriptBinding| -> SealedMessage {
        let raw = &sealed.signed_enc_message[64..];
        let old_len = u16::from_be_bytes([raw[1], raw[2]]) as usize;
        let aead_ct = &raw[3 + old_len..];
        let new_cbor = tampered.canonical_cbor().unwrap();
        let mut new_inner = Vec::with_capacity(3 + new_cbor.len() + aead_ct.len());
        new_inner.push(CIPHER_VERSION_SENDER_MLS_BOUND);
        new_inner.extend_from_slice(&(new_cbor.len() as u16).to_be_bytes());
        new_inner.extend_from_slice(&new_cbor);
        new_inner.extend_from_slice(aead_ct);

        let mut msg = sealed.clone();
        let sig = alice_t.sign_transport(&[SIG_PREFIX, new_inner.as_slice()].concat());
        let mut signed_enc = Vec::with_capacity(64 + new_inner.len());
        signed_enc.extend_from_slice(&sig);
        signed_enc.extend_from_slice(&new_inner);
        msg.signed_enc_message = signed_enc;
        msg
    };

    // Tamper field 1: space_uri (both tampered binding header AND cross-Space replay!).
    let mut b_space = binding.clone();
    b_space.space_uri =
        format!("at:space/{BOB_DID}/blue.catbird.partridge.conversation/{CONVO_V6}");
    let tampered_space = reframe_with_binding(&b_space);
    assert!(
        matches!(
            open_sender_committed_with_binding(
                &tampered_space,
                CONVO_V6,
                &mek,
                Some(&b_space.space_uri),
            ),
            Err(Error::Decrypt)
        ),
        "tampering space_uri must fail v6 AEAD decryption with Error::Decrypt"
    );
    // Cross-Space replay of unmodified valid ciphertext into a different Space URI:
    assert!(
        open_sender_committed_with_binding(
            &sealed,
            CONVO_V6,
            &mek,
            Some("at:space/did:plc:other/blue.catbird.partridge.conversation/other"),
        )
        .is_err(),
        "replaying valid v6 item into another Space URI must fail closed"
    );

    // Tamper field 2: mls_group_id.
    let mut b_group = binding.clone();
    b_group.mls_group_id[0] ^= 0x01;
    let tampered_group = reframe_with_binding(&b_group);
    assert!(
        matches!(
            open_sender_committed_with_binding(&tampered_group, CONVO_V6, &mek, Some(&space_uri)),
            Err(Error::Decrypt)
        ),
        "tampering mls_group_id must fail v6 AEAD with Error::Decrypt"
    );

    // Tamper field 3: mls_epoch.
    let mut b_epoch = binding.clone();
    b_epoch.mls_epoch += 1;
    let tampered_epoch = reframe_with_binding(&b_epoch);
    assert!(
        matches!(
            open_sender_committed_with_binding(&tampered_epoch, CONVO_V6, &mek, Some(&space_uri)),
            Err(Error::Decrypt)
        ),
        "tampering mls_epoch must fail v6 AEAD with Error::Decrypt"
    );
    // Even if the receipt's epoch were mutated to match, AEAD still rejects:
    let mut tampered_epoch_and_receipt = tampered_epoch.clone();
    tampered_epoch_and_receipt
        .sequencer_receipt
        .as_mut()
        .unwrap()
        .signed
        .payload
        .epoch = b_epoch.mls_epoch;
    assert!(matches!(
        open_sender_committed_with_binding(
            &tampered_epoch_and_receipt,
            CONVO_V6,
            &mek,
            Some(&space_uri),
        ),
        Err(Error::Decrypt)
    ));

    // Tamper field 4: sender_did.
    let mut b_did = binding.clone();
    b_did.sender_did = BOB_DID.to_owned();
    let tampered_did = reframe_with_binding(&b_did);
    assert!(
        matches!(
            open_sender_committed_with_binding(&tampered_did, CONVO_V6, &mek, Some(&space_uri)),
            Err(Error::Decrypt)
        ),
        "tampering sender_did must fail v6 AEAD with Error::Decrypt"
    );

    // Tamper field 5: sender_leaf_ed25519.
    let mut b_leaf = binding.clone();
    b_leaf.sender_leaf_ed25519[0] ^= 0xFF;
    let tampered_leaf = reframe_with_binding(&b_leaf);
    assert!(
        matches!(
            open_sender_committed_with_binding(&tampered_leaf, CONVO_V6, &mek, Some(&space_uri)),
            Err(Error::Decrypt)
        ),
        "tampering sender_leaf_ed25519 must fail v6 AEAD with Error::Decrypt"
    );

    // Tamper field 6: sequencer_receipt_hash.
    let mut b_rhash = binding.clone();
    b_rhash.sequencer_receipt_hash[31] ^= 0x80;
    let tampered_rhash = reframe_with_binding(&b_rhash);
    assert!(
        matches!(
            open_sender_committed_with_binding(&tampered_rhash, CONVO_V6, &mek, Some(&space_uri)),
            Err(Error::Decrypt)
        ),
        "tampering sequencer_receipt_hash must fail v6 AEAD with Error::Decrypt"
    );

    // Downgrade attack: strip v6 binding prefix so the bare DNDK-GCM ciphertext
    // is interpreted as legacy v4/v5 (which lacks the v6 MLS AAD suffix).
    {
        let raw = &sealed.signed_enc_message[64..];
        let old_len = u16::from_be_bytes([raw[1], raw[2]]) as usize;
        let aead_ct = &raw[3 + old_len..];
        let sig = alice_t.sign_transport(&[SIG_PREFIX, aead_ct].concat());
        let mut downgraded = sealed.clone();
        downgraded.signed_enc_message = [sig.as_slice(), aead_ct].concat();
        assert!(
            matches!(
                open_sender_committed_with_binding(&downgraded, CONVO_V6, &mek, Some(&space_uri)),
                Err(Error::Decrypt)
            ),
            "stripping v6 binding prefix to downgrade to legacy v4/v5 must fail AEAD decryption"
        );
    }

    // Backward compatibility: legacy v4/v5 items (`Suite::DndkGcm` tag 0x02) open cleanly alongside v6.
    let v4 = seal_sender(
        &mek,
        CONVO_V6,
        "msg-v4",
        timestamp + 1,
        b"legacy v4",
        &alice_t,
    )
    .unwrap();
    assert_eq!(v4.signed_enc_message[64], 0x02);
    assert_eq!(open_sender(&v4, CONVO_V6, &mek).unwrap(), b"legacy v4");
    let (v4_pt, v4_b) = open_sender_with_binding(&v4, CONVO_V6, &mek, Some(&space_uri)).unwrap();
    assert_eq!(v4_pt, b"legacy v4");
    assert!(v4_b.is_none());

    let r5 = make_archived_receipt(
        &seq_sk,
        ALICE_DID,
        ALICE_DEV_ID,
        &alice_t,
        CONVO_V6,
        &mls_group_id,
        "msg-v5",
        2,
        12,
        &[0x55u8; 32],
        b"committed v5",
    );
    let v5 = seal_sender_committed(
        &mek,
        CONVO_V6,
        "msg-v5",
        timestamp + 2,
        &[0x55u8; 32],
        b"committed v5",
        &r5,
        &alice_t,
    )
    .unwrap();
    assert_eq!(v5.signed_enc_message[64], 0x02);
    let (v5_nonce, v5_pt, v5_b) =
        open_sender_committed_with_binding(&v5, CONVO_V6, &mek, Some(&space_uri)).unwrap();
    assert_eq!(v5_nonce, [0x55u8; 32]);
    assert_eq!(v5_pt, b"committed v5");
    assert!(v5_b.is_none());
}

#[test]
fn v6_mls_bound_client_send_and_load_coexists_with_v5() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let (seq_sk, seq_pk) = sequencer_keys();
    net.set_sequencer_receipt_key(CONVO_V6, seq_pk);

    let convo_space = SpaceRef::parse(&format!(
        "at:space/{ALICE_DID}/blue.catbird.partridge.conversation/{CONVO_V6}"
    ))
    .unwrap();
    let space_uri = convo_space.to_string();

    let alice_t = transport(1);
    let bob_t = transport(2);
    for (did, t) in [(ALICE_DID, &alice_t), (BOB_DID, &bob_t)] {
        net.set_chat_devices(did, vec![t.transport_public_key()]);
        net.set_member_device_keys(
            CONVO_V6,
            did,
            vec![MemberDeviceKey {
                key: t.transport_public_key(),
                joined_chat_seq: 1,
                removed_chat_seq: None,
                device_id: None,
            }],
        );
    }

    let mut alice = block_on(Labyrinth::initialize(
        ALICE_DID,
        Box::new(transport(1)),
        space_backends_multi(ALICE_DID, &net, &host, &[(CONVO_V6, &convo_space)]),
    ))
    .unwrap();
    let mut bob = block_on(Labyrinth::initialize(
        BOB_DID,
        Box::new(transport(2)),
        space_backends_multi(BOB_DID, &net, &host, &[(CONVO_V6, &convo_space)]),
    ))
    .unwrap();

    let roster = block_on(alice.resolve_roster(&[ALICE_DID, BOB_DID])).unwrap();

    let group_id = [0x66u8; 32];
    // Message 1: existing v5 committed item (backward compat).
    let nonce1 = [0x11u8; 32];
    let frame1 = b"v5 committed message";
    let r1 = make_archived_receipt(
        &seq_sk,
        ALICE_DID,
        ALICE_DEV_ID,
        &alice_t,
        CONVO_V6,
        &group_id,
        "msg-1-v5",
        1,
        5,
        &nonce1,
        frame1,
    );
    block_on(alice.archive_outgoing_committed(
        CONVO_V6,
        &roster,
        "msg-1-v5",
        1_791_181_728_000,
        &nonce1,
        frame1,
        &r1,
    ))
    .unwrap();

    // Message 2: v6 MLS-transcript-bound item via `send_mls_bound`.
    let nonce2 = [0x22u8; 32];
    let frame2 = b"v6 mls-bound message";
    let r2 = make_archived_receipt(
        &seq_sk,
        ALICE_DID,
        ALICE_DEV_ID,
        &alice_t,
        CONVO_V6,
        &group_id,
        "msg-2-v6",
        2,
        5,
        &nonce2,
        frame2,
    );
    let binding2 = MlsTranscriptBinding::from_receipt(space_uri.clone(), &r2).unwrap();
    block_on(alice.send_mls_bound(
        CONVO_V6,
        &roster,
        "msg-2-v6",
        1_791_181_729_000,
        &nonce2,
        frame2,
        &r2,
        &binding2,
    ))
    .unwrap();
    block_on(alice.flush()).unwrap();

    // Both Alice and Bob load both messages seamlessly.
    for client in [&mut alice, &mut bob] {
        let history = block_on(client.load_thread(CONVO_V6, TimeRange::default())).unwrap();
        assert!(
            history.undecryptable.is_empty(),
            "{:?}",
            history.undecryptable
        );
        assert_eq!(history.messages.len(), 2);
        assert_eq!(history.messages[0].message_id, "msg-1-v5");
        assert_eq!(history.messages[0].frame, frame1);
        assert_eq!(history.messages[0].mls_binding, None);
        assert_eq!(history.messages[1].message_id, "msg-2-v6");
        assert_eq!(history.messages[1].frame, frame2);
        assert_eq!(history.messages[1].mls_binding.as_ref(), Some(&binding2));
    }

    // Wrong Space URI rejection at client send boundary.
    let bad_binding = MlsTranscriptBinding::from_receipt(
        format!("at:space/{BOB_DID}/blue.catbird.partridge.conversation/wrong"),
        &r2,
    )
    .unwrap();
    assert!(
        block_on(alice.send_mls_bound(
            CONVO_V6,
            &roster,
            "msg-3-bad",
            1_791_181_730_000,
            &nonce2,
            frame2,
            &r2,
            &bad_binding,
        ))
        .is_err()
    );
}

// =========================================================================
// 3. Proposal §2 — GGM Binary Puncturable GgmBucket & VaultKeyTable Proof
// =========================================================================

#[test]
fn ggm_bucket_puncture_bound_and_monotonic_merge() {
    assert_eq!(GGM_DEPTH, 12);
    assert_eq!(GGM_BUCKET_CAPACITY, 4096);

    let root_seed = [0x42u8; 32];
    let baseline = GgmBucket::new(root_seed);
    assert_eq!(baseline.node_count(), 1);
    assert_eq!(baseline.live_count(), 4096);

    let all_meks: Vec<[u8; 32]> = (0..GGM_BUCKET_CAPACITY)
        .map(|i| baseline.derive_mek(i).expect("live before puncture"))
        .collect();

    // Single puncture out of 4,096 yields <= 12 sibling nodes (<= 384 B of key material),
    // renders punctured slot None, and preserves ALL other 4,095 MEKs byte-identically.
    let target = 2026u16;
    let mut single = GgmBucket::new(root_seed);
    single.puncture(target).unwrap();
    assert!(single.node_count() <= GGM_DEPTH as usize);
    assert_eq!(single.node_count(), 12);
    assert!(single.node_count() * 32 <= 384);
    assert_eq!(single.live_count(), 4095);
    assert!(single.derive_mek(target).is_none());

    // Idempotent repeat puncture.
    single.puncture(target).unwrap();
    assert_eq!(single.node_count(), 12);
    assert_eq!(single.live_count(), 4095);

    for (idx, expected_mek) in all_meks.iter().enumerate() {
        let i = idx as u16;
        if i == target {
            assert_eq!(single.derive_mek(i), None);
        } else {
            assert_eq!(single.derive_mek(i), Some(*expected_mek));
        }
    }

    // Concurrent multi-device deletes + monotonic `merge_punctures` (zero resurrection!).
    let dev_a_deletes = [0u16, 1, 7, 1024, 2047, 4095];
    let dev_b_deletes = [1u16, 42, 1024, 2048, 3333, 4094];

    let mut dev_a = GgmBucket::new(root_seed);
    let mut dev_b = GgmBucket::new(root_seed);
    for idx in dev_a_deletes {
        dev_a.puncture(idx).unwrap();
    }
    for idx in dev_b_deletes {
        dev_b.puncture(idx).unwrap();
    }

    let mut merged_ab = dev_a.clone();
    merged_ab.merge_punctures(&dev_b).unwrap();
    let mut merged_ba = dev_b.clone();
    merged_ba.merge_punctures(&dev_a).unwrap();

    // Commutativity + exact union of punctures (zero resurrection!).
    assert_eq!(merged_ab.nodes().len(), merged_ba.nodes().len());
    let expected_dead: std::collections::BTreeSet<u16> =
        dev_a_deletes.into_iter().chain(dev_b_deletes).collect();
    assert_eq!(
        merged_ab.live_count(),
        GGM_BUCKET_CAPACITY - expected_dead.len() as u16
    );
    for (idx, expected_mek) in all_meks.iter().enumerate() {
        let i = idx as u16;
        if expected_dead.contains(&i) {
            assert_eq!(merged_ab.derive_mek(i), None);
            assert_eq!(merged_ba.derive_mek(i), None);
        } else {
            assert_eq!(merged_ab.derive_mek(i), Some(*expected_mek));
            assert_eq!(merged_ba.derive_mek(i), Some(*expected_mek));
        }
    }

    // Merging buckets from different root seeds MUST fail closed.
    let unrelated = GgmBucket::new([0x99u8; 32]);
    assert!(merged_ab.merge_punctures(&unrelated).is_err());

    // VaultKeyTable seal/open + AAD binding tamper checks.
    let mut table = VaultKeyTable::new();
    table.compacted_through_epoch = Some(0);
    table
        .ggm_buckets
        .insert((THREAD_OWNER.to_owned(), 0), merged_ab);
    table
        .ingested_meks
        .insert(ingested_mek_key(&[0xABu8; 12]), [0xCDu8; 32]);

    let epoch_root = [0x77u8; 32];
    let epoch_head = [0x88u8; 32];
    let sealed_blob = table
        .seal(&epoch_root, ALICE_DID, 1, &epoch_head)
        .expect("seal VaultKeyTable");
    let opened = VaultKeyTable::open(&sealed_blob, &epoch_root, ALICE_DID, 1, &epoch_head)
        .expect("open VaultKeyTable");
    assert_eq!(opened.version, 1);
    assert_eq!(opened.compacted_through_epoch, Some(0));
    assert_eq!(
        opened.lookup_conversation_mek(&[0xABu8; 12]),
        Some([0xCDu8; 32])
    );

    // Wrong AAD components or wrong root key all fail closed with Error::Decrypt.
    assert!(matches!(
        VaultKeyTable::open(&sealed_blob, &[0x78u8; 32], ALICE_DID, 1, &epoch_head),
        Err(Error::Decrypt)
    ));
    assert!(matches!(
        VaultKeyTable::open(&sealed_blob, &epoch_root, BOB_DID, 1, &epoch_head),
        Err(Error::Decrypt)
    ));
    assert!(matches!(
        VaultKeyTable::open(&sealed_blob, &epoch_root, ALICE_DID, 2, &epoch_head),
        Err(Error::Decrypt)
    ));
    assert!(matches!(
        VaultKeyTable::open(&sealed_blob, &epoch_root, ALICE_DID, 1, &[0x89u8; 32]),
        Err(Error::Decrypt)
    ));
}

// =========================================================================
// 4. Proposal §2 — Full Hard Shred ("Vault Bleed") End-to-End Test
// =========================================================================

#[test]
fn hard_shred_vault_bleed_end_to_end() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let share_store = MemoryShareStore::new(ALICE_DID);

    let keep_space = SpaceRef::parse(&format!(
        "at:space/{ALICE_DID}/blue.catbird.partridge.conversation/{THREAD_KEEP}"
    ))
    .unwrap();
    let shred_space = SpaceRef::parse(&format!(
        "at:space/{ALICE_DID}/blue.catbird.partridge.conversation/{THREAD_SHRED}"
    ))
    .unwrap();
    let owner_space = SpaceRef::parse(&format!(
        "at:space/{ALICE_DID}/blue.catbird.partridge.conversation/{THREAD_OWNER}"
    ))
    .unwrap();

    let dev1_t = transport(21);
    let dev2_t = transport(22);
    net.set_chat_devices(
        ALICE_DID,
        vec![dev1_t.transport_public_key(), dev2_t.transport_public_key()],
    );
    for tid in [THREAD_KEEP, THREAD_SHRED, THREAD_OWNER] {
        net.set_member_device_keys(
            tid,
            ALICE_DID,
            vec![
                MemberDeviceKey {
                    key: dev1_t.transport_public_key(),
                    joined_chat_seq: 1,
                    removed_chat_seq: None,
                    device_id: None,
                },
                MemberDeviceKey {
                    key: dev2_t.transport_public_key(),
                    joined_chat_seq: 1,
                    removed_chat_seq: None,
                    device_id: None,
                },
            ],
        );
    }

    let spaces = [
        (THREAD_KEEP, &keep_space),
        (THREAD_SHRED, &shred_space),
        (THREAD_OWNER, &owner_space),
    ];

    // Step 1: Initialize Alice (Device 1) at Epoch 0 and create a V3 recovery code
    // (backed by `RecoveryShares`) at Epoch 0.
    let mut alice = block_on(Labyrinth::initialize(
        ALICE_DID,
        Box::new(transport(21)),
        space_backends_multi(ALICE_DID, &net, &host, &spaces),
    ))
    .unwrap();
    alice.set_recovery_shares(Some(RecoveryShares::new(Box::new(share_store.clone()))));
    assert_eq!(alice.latest_epoch(), 0);
    assert!(alice.has_epoch_root(0));

    let old_recovery = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    assert_eq!(alice.latest_epoch(), 1);
    assert!(share_store.has_share(&old_recovery.vdevice_id));

    // Step 2: Archive messages across Epoch 0:
    //  - 2 ConversationSpace messages with Hawk-HPKE MEK wraps to Epoch 0:
    //      * `msg-keep-conv` (THREAD_KEEP, MEK #1 -> SURVIVES via VaultKeyTable.ingested_meks)
    //      * `msg-shred-conv` (THREAD_SHRED, MEK #2 -> SHREDDED, NOT in VaultKeyTable!)
    //  - 2 GGM `ownerBatch` messages in bucket `(THREAD_OWNER, 0)`:
    //      * `msg-keep-ggm` (slot 7 -> SURVIVES in VaultKeyTable.ggm_buckets)
    //      * `msg-shred-ggm` (slot 8 -> PUNCTURED in VaultKeyTable.ggm_buckets)
    let roster = block_on(alice.resolve_roster(&[ALICE_DID])).unwrap();
    let keep_outcome = block_on(alice.archive_outgoing(
        THREAD_KEEP,
        &roster,
        "msg-keep-conv",
        1_791_181_730_000,
        b"surviving conversation message 1",
    ))
    .unwrap();
    block_on(alice.flush()).unwrap();
    let keep_mek_id = keep_outcome.mek_written.expect("minted keep MEK").mek_id;

    let shred_outcome = block_on(alice.archive_outgoing(
        THREAD_SHRED,
        &roster,
        "msg-shred-conv",
        1_791_181_731_000,
        b"deleted conversation message 2 (hostile host snapshots Hawk-HPKE wrap!)",
    ))
    .unwrap();
    block_on(alice.flush()).unwrap();
    let shred_mek_id = shred_outcome.mek_written.expect("minted shred MEK").mek_id;
    assert_ne!(keep_mek_id, shred_mek_id);

    let mut table = VaultKeyTable::new();
    table
        .ggm_buckets
        .insert((THREAD_OWNER.to_owned(), 0), GgmBucket::new([0x31u8; 32]));
    block_on(alice.archive_owner_ggm(
        THREAD_OWNER,
        "msg-keep-ggm",
        1_791_181_732_000,
        b"surviving GGM owner message 3",
        0,
        7,
        &table,
    ))
    .unwrap();
    block_on(alice.archive_owner_ggm(
        THREAD_OWNER,
        "msg-shred-ggm",
        1_791_181_733_000,
        b"punctured GGM owner message 4 (hostile host ignores DELETE!)",
        0,
        8,
        &table,
    ))
    .unwrap();
    block_on(alice.flush()).unwrap();

    // Hostile Space host IGNORES DELETE: all Epoch 0 batches, Epoch 0 Hawk-HPKE
    // `MekDistribution` wraps, and Epoch 0 `ownerBatch` ciphertext stay untouched!
    // Device ingests ONLY the surviving MEK(s) into `VaultKeyTable` and punctures
    // the deleted GGM slot (slot 8), shredding `shred_mek_id`.
    let keep_mek = alice
        .cached_meks(THREAD_KEEP)
        .iter()
        .find(|m| *m.id() == keep_mek_id)
        .expect("cached keep MEK")
        .clone();
    let shred_mek = alice
        .cached_meks(THREAD_SHRED)
        .iter()
        .find(|m| *m.id() == shred_mek_id)
        .expect("cached shred MEK")
        .clone();
    table.ingest_conversation_mek(&keep_mek);
    table.ingest_conversation_mek(&shred_mek);
    assert!(table.shred_conversation_mek(&shred_mek_id));
    table.puncture_slot(THREAD_OWNER, 0, 8).unwrap();

    // Step 3: Explicit user-triggered Hard Shred Compaction Cut (Epoch 1 -> Epoch 2).
    let (report, unfinished) = block_on(alice.hard_shred_compaction_cut_with_report(&table))
        .expect("hard shred compaction cut");
    assert!(unfinished.is_none(), "publication failed: {unfinished:?}");
    assert_eq!(report.new_epoch, 2);

    // Recovery virtual device MUST have been re-targeted directly to Epoch 2 and
    // the old Epoch 1 recovery share MUST have been deleted!
    assert_eq!(report.invalidated_recovery_methods.len(), 1);
    assert!(!share_store.has_share(&old_recovery.vdevice_id));
    let new_recovery = report
        .rekeyed_recovery
        .expect("recovery method re-targeted to Epoch 2");
    assert!(share_store.has_share(&new_recovery.vdevice_id));
    assert_eq!(share_store.count(), 1);

    // Assertion 1: Local state holds ZERO pre-cut root keys (`sk_epoch_0`, `sk_epoch_1` zeroized/evicted).
    assert_eq!(alice.latest_epoch(), 2);
    assert!(!alice.has_epoch_root(0));
    assert!(!alice.has_epoch_root(1));
    assert!(alice.has_epoch_root(2));
    assert_eq!(alice.cached_epoch_seqs(), vec![2]);
    assert!(matches!(
        block_on(alice.mailbox_keys_for(1)),
        Err(Error::Shredded)
    ));
    // Persisted state export/reload ALSO holds zero pre-cut root keys!
    let exported = alice.export_state().expect("export state");
    let mut reloaded = block_on(Labyrinth::from_state(
        &exported,
        ALICE_DID,
        Box::new(transport(21)),
        space_backends_multi(ALICE_DID, &net, &host, &spaces),
    ))
    .expect("reload state");
    assert!(!reloaded.has_epoch_root(0));
    assert!(!reloaded.has_epoch_root(1));
    assert_eq!(reloaded.cached_epoch_seqs(), vec![2]);
    assert!(matches!(
        block_on(reloaded.mailbox_keys_for(1)),
        Err(Error::Shredded)
    ));

    // Assertion 2: `EpochPublic` hash chain (`seq 0 -> 1 -> 2`, `prev_head`, `prev_sig`)
    // remains 100% valid and verifiable AND Epoch 2 validates against its Lexicon!
    block_on(alice.check_epoch_integrity()).expect("epoch integrity valid after Hard Shred");
    let mb_space = SpaceRef::parse(&format!(
        "at:space/{ALICE_DID}/blue.catbird.partridge.mailbox/self"
    ))
    .unwrap();
    let mb_inspect = SpaceMailboxStore::new(host.client(ALICE_DID), mb_space, ALICE_DID.to_owned());
    let raw_e0 = block_on(mb_inspect.get_epoch(0)).unwrap().unwrap().value;
    let raw_e1 = block_on(mb_inspect.get_epoch(1)).unwrap().unwrap().value;
    let raw_e2 = block_on(mb_inspect.get_epoch(2)).unwrap().unwrap().value;
    let lex = lexicon::Lexicons::load_partridge();
    lex.validate_record(nsid::EPOCH, &serde_json::to_value(&raw_e2).unwrap())
        .expect("Hard Shred Epoch 2 record validates against blue.catbird.partridge.epoch");
    let rec0 = raw_e0.to_record().unwrap();
    let rec1 = raw_e1.to_record().unwrap();
    let rec2 = raw_e2.to_record().unwrap();
    assert!(rec2.compaction_cut);
    assert!(rec2.encrypted_prev_root.is_none());
    assert!(rec2.encrypted_prev_seq.is_none());
    assert!(rec2.compacted_key_table.is_some());
    assert!(rec2.is_hard_shred_boundary());
    verify_epoch_public_chain(
        ALICE_DID,
        &[
            rec0.public.to_protocol_header(),
            rec1.public.to_protocol_header(),
            rec2.public.to_protocol_header(),
        ],
        0,
    )
    .expect("EpochPublic chain 0 -> 1 -> 2 remains 100% valid");

    // Old pre-cut recovery code MUST fail (its virtual device & V3 share were destroyed!).
    assert!(
        block_on(Labyrinth::restore_with_recovery_code_shared(
            ALICE_DID,
            &old_recovery.code.to_string(),
            Box::new(transport(22)),
            space_backends_multi(ALICE_DID, &net, &host, &spaces),
            Some(RecoveryShares::new(Box::new(share_store.clone()))),
        ))
        .is_err(),
        "old pre-cut recovery code must be permanently invalidated after Hard Shred"
    );

    // Assertion 3: New/recovered Device 2 enrolling via the re-targeted V3 recovery
    // code restores directly at Epoch 2 -> Epoch 3, decrypts surviving messages via
    // `VaultKeyTable`, and CANNOT decrypt shredded messages even when fed the hostile
    // Space host's preserved pre-cut Hawk-HPKE snapshot!
    let (mut dev2, enrollment) = block_on(Labyrinth::restore_with_recovery_code_shared(
        ALICE_DID,
        &new_recovery.code.to_string(),
        Box::new(transport(22)),
        space_backends_multi(ALICE_DID, &net, &host, &spaces),
        Some(RecoveryShares::new(Box::new(share_store.clone()))),
    ))
    .expect("restore Device 2 via re-targeted V3 recovery code");
    assert!(enrollment.unfinished.is_none());
    assert_eq!(dev2.latest_epoch(), 3);
    assert!(!dev2.has_epoch_root(0));
    assert!(!dev2.has_epoch_root(1));
    assert!(dev2.has_epoch_root(2));
    assert!(dev2.has_epoch_root(3));
    assert_eq!(dev2.cached_epoch_seqs(), vec![2, 3]);
    assert!(matches!(
        block_on(dev2.mailbox_keys_for(1)),
        Err(Error::Shredded)
    ));

    // Verify full 0 -> 1 -> 2 -> 3 public hash chain is valid!
    let raw_e3 = block_on(mb_inspect.get_epoch(3)).unwrap().unwrap().value;
    let rec3 = raw_e3.to_record().unwrap();
    assert!(!rec3.compaction_cut);
    assert!(rec3.encrypted_prev_root.is_some());
    verify_epoch_public_chain(
        ALICE_DID,
        &[
            rec0.public.to_protocol_header(),
            rec1.public.to_protocol_header(),
            rec2.public.to_protocol_header(),
            rec3.public.to_protocol_header(),
        ],
        0,
    )
    .expect("EpochPublic chain 0 -> 1 -> 2 -> 3 remains 100% valid");

    // Device 2 reads surviving ConversationSpace message (Message 1) via `VaultKeyTable`:
    let keep_hist = block_on(dev2.load_thread(THREAD_KEEP, TimeRange::default())).unwrap();
    assert!(
        keep_hist.undecryptable.is_empty(),
        "{:?}",
        keep_hist.undecryptable
    );
    assert_eq!(keep_hist.messages.len(), 1);
    assert_eq!(keep_hist.messages[0].message_id, "msg-keep-conv");
    assert_eq!(
        keep_hist.messages[0].frame,
        b"surviving conversation message 1"
    );

    // Device 2 CANNOT decrypt shredded ConversationSpace message (Message 2), even
    // though the hostile Space host preserved its Epoch 0 Hawk-HPKE `MekDistribution`!
    let shred_hist = block_on(dev2.load_thread(THREAD_SHRED, TimeRange::default())).unwrap();
    assert!(shred_hist.messages.is_empty());
    assert_eq!(shred_hist.undecryptable.len(), 1);
    assert_eq!(shred_hist.undecryptable[0].message_id, "msg-shred-conv");
    assert_eq!(shred_hist.undecryptable[0].error, Error::Shredded);

    // Device 2 reads surviving GGM ownerBatch message (slot 7) and places
    // punctured GGM ownerBatch message (slot 8) in `shredded` (not `undecryptable`)!
    let owner_hist = block_on(dev2.load_owner_thread(THREAD_OWNER)).unwrap();
    assert_eq!(owner_hist.messages.len(), 1);
    assert_eq!(owner_hist.messages[0].message_id, "msg-keep-ggm");
    assert_eq!(
        owner_hist.messages[0].frame,
        b"surviving GGM owner message 3"
    );
    assert_eq!(owner_hist.messages[0].source, MessageSource::Owner);
    assert!(
        owner_hist.undecryptable.is_empty(),
        "{:?}",
        owner_hist.undecryptable
    );
    assert_eq!(owner_hist.shredded.len(), 1);
    assert_eq!(owner_hist.shredded[0].message_id, "msg-shred-ggm");

    // Device 1 (after reload) ALSO sees the exact same survival/shred results!
    let d1_keep = block_on(reloaded.load_thread(THREAD_KEEP, TimeRange::default())).unwrap();
    assert_eq!(d1_keep.messages.len(), 1);
    assert_eq!(
        d1_keep.messages[0].frame,
        b"surviving conversation message 1"
    );
    let d1_shred = block_on(reloaded.load_thread(THREAD_SHRED, TimeRange::default())).unwrap();
    assert!(d1_shred.messages.is_empty());
    assert_eq!(d1_shred.undecryptable.len(), 1);
    assert_eq!(d1_shred.undecryptable[0].error, Error::Shredded);
    let d1_owner = block_on(reloaded.load_owner_thread(THREAD_OWNER)).unwrap();
    assert_eq!(d1_owner.messages.len(), 1);
    assert_eq!(d1_owner.messages[0].message_id, "msg-keep-ggm");
    assert!(
        d1_owner.undecryptable.is_empty(),
        "{:?}",
        d1_owner.undecryptable
    );
    assert_eq!(d1_owner.shredded.len(), 1);
    assert_eq!(d1_owner.shredded[0].message_id, "msg-shred-ggm");
}

#[test]
fn tampered_non_cut_missing_back_link_still_fails_closed() {
    let t = transport(31);
    let dev = DeviceSecrets::generate().unwrap();
    let (p0, n0) = open_genesis(ALICE_DID, &dev, &t).unwrap();
    let e0 = p0.assign_id(space_epoch_id(0));

    let mut table = VaultKeyTable::new();
    table
        .ggm_buckets
        .insert((THREAD_OWNER.to_owned(), 0), GgmBucket::new([0x55u8; 32]));
    let (p1, n1) = open_hard_shred_epoch(
        ALICE_DID,
        &e0,
        &n0.record.public,
        &n0.members,
        &[],
        &[],
        &table,
        &dev,
        &t,
    )
    .expect("open hard shred epoch 1");
    let e1 = p1.assign_id(space_epoch_id(1));

    let (p2, n2) = open_next(
        ALICE_DID,
        &e1,
        &n1.record.public,
        &n1.members,
        &[],
        &dev,
        &t,
    )
    .expect("open normal epoch 2 after hard shred");
    let e2 = p2.assign_id(space_epoch_id(2));

    // Clean walk_back stops at HardShredBoundary (Epoch 1) and returns [e2, e1].
    let (recovered, cut) = walk_back(
        ALICE_DID,
        &e2,
        &[
            (&e0.epoch_id, &n0.record),
            (&e1.epoch_id, &n1.record),
            (&e2.epoch_id, &n2.record),
        ],
    )
    .expect("walk_back stops cleanly at Hard Shred boundary");
    assert_eq!(cut, Some(1));
    assert_eq!(recovered.len(), 2);
    assert_eq!(recovered[0].seq, 2);
    assert_eq!(recovered[1].seq, 1);

    // Direct `step_backward` on Epoch 1 reports HardShredBoundary; `backward_chain`
    // returns Err(NotRecipient).
    assert!(matches!(
        step_backward(ALICE_DID, &e1, &n1.record, &e0.epoch_id),
        Ok(BackwardStep::HardShredBoundary {
            cut_epoch: 1,
            compacted_through_epoch: 0,
        })
    ));
    assert!(matches!(
        backward_chain(&e1, &n1.record, &e0.epoch_id),
        Err(Error::NotRecipient)
    ));

    // Tampered Epoch 1: `encrypted_prev_root = None` with `compaction_cut = false`
    // MUST fail closed everywhere!
    let mut tampered_rec: EpochRecord = n1.record.clone();
    tampered_rec.compaction_cut = false;
    tampered_rec.compacted_key_table = None;
    tampered_rec.compacted_key_table_cid = None;
    assert!(!tampered_rec.is_hard_shred_boundary());

    let tampered_wire = Epoch::from_record(&tampered_rec, datetime_from_ms(1_791_181_740_000));
    assert!(
        matches!(tampered_wire.to_record(), Err(Error::Malformed(_))),
        "Epoch::to_record must reject seq > 0 with encrypted_prev_root == None and compaction_cut == false"
    );
    assert!(
        matches!(
            step_backward(ALICE_DID, &e1, &tampered_rec, &e0.epoch_id),
            Err(Error::Malformed(_))
        ),
        "step_backward must fail closed on non-cut missing back-link"
    );
    assert!(
        matches!(
            backward_chain(&e1, &tampered_rec, &e0.epoch_id),
            Err(Error::Malformed(_))
        ),
        "backward_chain must fail closed on non-cut missing back-link"
    );
    assert!(
        matches!(
            walk_back(
                ALICE_DID,
                &e2,
                &[
                    (&e0.epoch_id, &n0.record),
                    (&e1.epoch_id, &tampered_rec),
                    (&e2.epoch_id, &n2.record),
                ],
            ),
            Err(Error::Malformed(_))
        ),
        "walk_back must fail closed on non-cut missing back-link"
    );

    // Tampered Epoch 1: `compaction_cut = true` with corrupted `compacted_key_table`
    // ciphertext (suite header OR AEAD tag/KC) MUST ALSO fail closed!
    let mut bad_table_suite = n1.record.clone();
    bad_table_suite.compacted_key_table.as_mut().unwrap()[0] ^= 0xFF;
    assert!(
        step_backward(ALICE_DID, &e1, &bad_table_suite, &e0.epoch_id).is_err(),
        "corrupted compacted_key_table suite byte must fail closed"
    );
    let mut bad_table_tag = n1.record.clone();
    *bad_table_tag
        .compacted_key_table
        .as_mut()
        .unwrap()
        .last_mut()
        .unwrap() ^= 0xFF;
    assert!(
        matches!(
            step_backward(ALICE_DID, &e1, &bad_table_tag, &e0.epoch_id),
            Err(Error::Decrypt)
        ),
        "corrupted compacted_key_table tag must fail AEAD authentication with Error::Decrypt"
    );
}

#[test]
fn hard_shred_sibling_device_sync_evicts_pre_cut_roots() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let keep_space = SpaceRef::parse(&format!(
        "at:space/{ALICE_DID}/blue.catbird.partridge.conversation/{THREAD_KEEP}"
    ))
    .unwrap();
    let spaces = [(THREAD_KEEP, &keep_space)];

    let dev1_t = transport(41);
    let dev2_t = transport(42);
    net.set_chat_devices(
        ALICE_DID,
        vec![dev1_t.transport_public_key(), dev2_t.transport_public_key()],
    );
    net.set_member_device_keys(
        THREAD_KEEP,
        ALICE_DID,
        vec![
            MemberDeviceKey {
                key: dev1_t.transport_public_key(),
                joined_chat_seq: 1,
                removed_chat_seq: None,
                device_id: None,
            },
            MemberDeviceKey {
                key: dev2_t.transport_public_key(),
                joined_chat_seq: 1,
                removed_chat_seq: None,
                device_id: None,
            },
        ],
    );

    let mut dev1 = block_on(Labyrinth::initialize(
        ALICE_DID,
        Box::new(transport(41)),
        space_backends_multi(ALICE_DID, &net, &host, &spaces),
    ))
    .unwrap();
    let setup = block_on(dev1.create_recovery_code(Mechanism::Code)).unwrap();
    let (mut dev2, _) = block_on(Labyrinth::restore_with_recovery_code(
        ALICE_DID,
        &setup.code.to_string(),
        Box::new(transport(42)),
        space_backends_multi(ALICE_DID, &net, &host, &spaces),
    ))
    .unwrap();
    block_on(dev1.sync_epochs()).unwrap();
    assert_eq!(dev1.latest_epoch(), 1);
    assert_eq!(dev2.latest_epoch(), 1);
    assert!(dev2.has_epoch_root(0));
    assert!(dev2.has_epoch_root(1));

    // Device 1 triggers explicit Hard Shred (Epoch 1 -> Epoch 2).
    let mut table = VaultKeyTable::new();
    table
        .ggm_buckets
        .insert((THREAD_KEEP.to_owned(), 0), GgmBucket::new([0x66u8; 32]));
    block_on(dev1.hard_shred_compaction_cut(&table)).unwrap();
    assert_eq!(dev1.latest_epoch(), 2);
    assert_eq!(dev1.cached_epoch_seqs(), vec![2]);

    // Sibling Device 2 syncs forward into Epoch 2, adopts `VaultKeyTable`, and
    // evicts pre-cut roots (0 and 1)!
    let sync = block_on(dev2.sync_epochs()).unwrap();
    assert_eq!(sync.to, 2);
    assert!(!dev2.has_epoch_root(0));
    assert!(!dev2.has_epoch_root(1));
    assert!(dev2.has_epoch_root(2));
    assert_eq!(dev2.cached_epoch_seqs(), vec![2]);
    assert!(dev2.vault_key_table().is_some());
    assert_eq!(
        dev2.vault_key_table().unwrap().compacted_through_epoch,
        Some(1)
    );
}

#[test]
fn shredded_owner_items_route_to_shredded_while_tampered_and_not_recipient_stay_undecryptable() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let keep_space = SpaceRef::parse(&format!(
        "at:space/{ALICE_DID}/blue.catbird.partridge.conversation/{THREAD_KEEP}"
    ))
    .unwrap();
    let spaces = [(THREAD_KEEP, &keep_space)];

    let dev1_t = transport(51);
    net.set_chat_devices(ALICE_DID, vec![dev1_t.transport_public_key()]);

    let mut alice = block_on(Labyrinth::initialize(
        ALICE_DID,
        Box::new(transport(51)),
        space_backends_multi(ALICE_DID, &net, &host, &spaces),
    ))
    .unwrap();

    // 1. Archive a legacy/epoch-root owner message in Epoch 0 (will be evicted by Hard Shred).
    block_on(alice.archive_owner(
        THREAD_OWNER,
        "msg-evicted-epoch0",
        100,
        b"epoch-0 owner message",
    ))
    .unwrap();
    block_on(alice.flush()).unwrap();

    // 2. Archive GGM owner messages in bucket 0 (slots 1, 2, 3) and a missing-bucket GGM message
    //    in bucket 99 (not present in the compacted VaultKeyTable).
    let mut table = VaultKeyTable::new();
    table.insert_bucket(THREAD_OWNER, 0, GgmBucket::new([0x88u8; 32]));
    let mut missing_bucket_table = VaultKeyTable::new();
    missing_bucket_table.insert_bucket(THREAD_OWNER, 99, GgmBucket::new([0x99u8; 32]));

    let ggm_live = labyrinth::vault_key_table::seal_owner_ggm_item(
        &table,
        0,
        THREAD_OWNER,
        0,
        1,
        "msg-ggm-live",
        200,
        b"live ggm",
    )
    .unwrap();
    let ggm_punctured = labyrinth::vault_key_table::seal_owner_ggm_item(
        &table,
        0,
        THREAD_OWNER,
        0,
        2,
        "msg-ggm-punctured",
        300,
        b"punctured ggm",
    )
    .unwrap();
    let mut ggm_tampered = labyrinth::vault_key_table::seal_owner_ggm_item(
        &table,
        0,
        THREAD_OWNER,
        0,
        3,
        "msg-ggm-tampered",
        400,
        b"tampered ggm",
    )
    .unwrap();
    let last = ggm_tampered.encrypted.len() - 1;
    ggm_tampered.encrypted[last] ^= 0xFF;

    let ggm_missing_bucket = labyrinth::vault_key_table::seal_owner_ggm_item(
        &missing_bucket_table,
        0,
        THREAD_OWNER,
        99,
        0,
        "msg-ggm-missing-bucket",
        500,
        b"missing bucket",
    )
    .unwrap();

    let mb_space = SpaceRef::parse(&format!(
        "at:space/{ALICE_DID}/blue.catbird.partridge.mailbox/self"
    ))
    .unwrap();
    let mb_writer = SpaceMailboxStore::new(host.client(ALICE_DID), mb_space, ALICE_DID.to_owned())
        .with_clock(Arc::new(|| 1_791_181_740_000));
    let ggm_batch = labyrinth::records::OwnerBatch::from_messages(
        &[ggm_live, ggm_punctured, ggm_tampered, ggm_missing_bucket],
        datetime_from_ms(1_791_181_740_000),
    )
    .unwrap();
    block_on(mb_writer.append_owner_batch(&ggm_batch)).unwrap();

    // Puncture slot 2 and trigger Hard Shred Compaction Cut (Epoch 0 -> Epoch 1).
    table.puncture_slot(THREAD_OWNER, 0, 2).unwrap();
    block_on(alice.hard_shred_compaction_cut(&table)).unwrap();

    // Load the owner thread:
    // - `msg-ggm-live` decrypts normally into `messages`.
    // - `msg-evicted-epoch0` (HardShredBoundary) and `msg-ggm-punctured` (punctured GGM slot)
    //   land in `shredded`, NOT `undecryptable`.
    // - `msg-ggm-tampered` (`Error::Decrypt`) and `msg-ggm-missing-bucket` (`Error::NotRecipient`)
    //   stay in `undecryptable`, NOT `shredded`.
    let hist = block_on(alice.load_owner_thread(THREAD_OWNER)).unwrap();
    assert_eq!(hist.messages.len(), 1);
    assert_eq!(hist.messages[0].message_id, "msg-ggm-live");
    assert_eq!(hist.messages[0].frame, b"live ggm");

    let shredded_ids: Vec<(&str, u64)> = hist
        .shredded
        .iter()
        .map(|s| (s.message_id.as_str(), s.timestamp))
        .collect();
    assert_eq!(
        shredded_ids,
        vec![("msg-evicted-epoch0", 100), ("msg-ggm-punctured", 300)]
    );

    let undecryptable: Vec<(&str, Error)> = hist
        .undecryptable
        .iter()
        .map(|u| (u.message_id.as_str(), u.error.clone()))
        .collect();
    assert_eq!(
        undecryptable,
        vec![
            ("msg-ggm-tampered", Error::Decrypt),
            ("msg-ggm-missing-bucket", Error::NotRecipient),
        ]
    );
}
