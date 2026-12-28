//! End-to-end integration tests for Partridge hardening cutover:
//! - Automatic `PARTRIDGE-PROMOTE-V1:` `promotionSig` emission via `KeyPublisher::publish_with_promotion_sig`
//!   and reuse as `recoveryChainProof`
//! - `ChatDeviceKey` rejecting `pending_approval` and `unattested` devices
//! - `VirtualDevice.rpId` creation, inspection, and filtering
//! - `Initiator::to_secret_bytes` / `from_secret_bytes` cross-process OTC enrollment
//! - V3 recovery-share hybrid PQ transit seal/open round-trip

#[path = "support/net.rs"]
mod net;
#[path = "support/shares.rs"]
mod shares;

use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signer as _, SigningKey};
use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::client::{
    Labyrinth, inspect_passkey_bundle, list_passkey_bundles_for_rp_id, passkey_bundles_for_rp_id,
};
use labyrinth::encoding::{RandomFillHook, with_random_hook};
use labyrinth::mailbox::{EpochPublic, MailboxKeys};
use labyrinth::otc::{Initiator, OneTimeCode};
use labyrinth::protocol::{
    RecoveryTransitKeypair, seal_recovery_share, verify_promotion_sig, verify_recovery_chain_proof,
};
use labyrinth::records::MailboxKeysRecord;
use labyrinth::recovery_code::CodeVersion;
use labyrinth::recovery_share::{RecoveryShare, RecoveryShares, ShareStore};
use labyrinth::sign::TransportSigner;
use labyrinth::store::memory::MemoryBackend;
use labyrinth::store::{
    ChatDeviceKey, ChatDeviceStatus, KeyPublisher, MailboxDirectory, MailboxStore as _,
    MemberDeviceKey, SequencerReceiptKey, is_valid_uuid_v4,
};
use labyrinth::virtual_device::Mechanism;

use net::{A, TestClock, backends};
use shares::MemoryShares;

struct DeviceSigner {
    device_id: String,
    key: SigningKey,
}

impl DeviceSigner {
    fn new(device_id: &str, seed: u8) -> Self {
        Self {
            device_id: device_id.to_owned(),
            key: SigningKey::from_bytes(&[seed; 32]),
        }
    }
}

impl TransportSigner for DeviceSigner {
    fn transport_public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    fn sign_transport(&self, msg: &[u8]) -> [u8; 64] {
        self.key.sign(msg).to_bytes()
    }

    fn transport_device_id(&self) -> Option<&str> {
        Some(&self.device_id)
    }
}

type PublishedRecord = (MailboxKeysRecord, Option<[u8; 64]>);

struct RecordingPromotionPublisher {
    inner: Box<dyn KeyPublisher>,
    published: Arc<Mutex<Vec<PublishedRecord>>>,
}

#[async_trait::async_trait]
impl KeyPublisher for RecordingPromotionPublisher {
    async fn publish(&self, record: &MailboxKeysRecord) -> labyrinth::Result<()> {
        self.published.lock().unwrap().push((record.clone(), None));
        self.inner.publish(record).await
    }

    async fn publish_with_promotion_sig(
        &self,
        record: &MailboxKeysRecord,
        promotion_sig: Option<&[u8; 64]>,
    ) -> labyrinth::Result<()> {
        self.published
            .lock()
            .unwrap()
            .push((record.clone(), promotion_sig.copied()));
        self.inner
            .publish_with_promotion_sig(record, promotion_sig)
            .await
    }

    async fn retract(&self) -> labyrinth::Result<()> {
        self.inner.retract().await
    }
}

/// ShareStore wrapper that runs every `get_share` through canonical hybrid-PQ
/// `labyrinth_protocol::recovery_transit` seal/open (verifying I16 end-to-end).
struct PqTransitShareStore {
    did: String,
    inner: MemoryShares,
}

#[async_trait::async_trait]
impl ShareStore for PqTransitShareStore {
    async fn put_share(
        &self,
        vdevice_id: &[u8; 16],
        share: &RecoveryShare,
        fetch_verifier: &[u8; 32],
        mechanism: Mechanism,
    ) -> labyrinth::Result<()> {
        self.inner
            .put_share(vdevice_id, share, fetch_verifier, mechanism)
            .await
    }

    async fn get_share(
        &self,
        vdevice_id: &[u8; 16],
        fetch_token: &[u8; 32],
    ) -> labyrinth::Result<Option<RecoveryShare>> {
        let Some(raw) = self.inner.get_share(vdevice_id, fetch_token).await? else {
            return Ok(None);
        };
        let kp = RecoveryTransitKeypair::generate().map_err(|_| Error::Rng)?;
        let (enc, sealed) = seal_recovery_share(
            &self.did,
            vdevice_id,
            &kp.public_key_bytes(),
            raw.as_bytes(),
        )
        .map_err(|_| Error::Decrypt)?;
        let opened = kp
            .open(&self.did, vdevice_id, &enc, &sealed)
            .map_err(|_| Error::Decrypt)?;
        Ok(Some(RecoveryShare::from_bytes(*opened)))
    }

    async fn delete_share(&self, vdevice_id: &[u8; 16]) -> labyrinth::Result<()> {
        self.inner.delete_share(vdevice_id).await
    }
}

#[test]
fn promotion_sig_emitted_on_publish_and_verifies_as_recovery_chain_proof() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let dev1_id = "11111111-1111-4111-8111-111111111111";
    let dev2_id = "22222222-2222-4222-8222-222222222222";
    assert!(is_valid_uuid_v4(dev1_id));
    assert!(is_valid_uuid_v4(dev2_id));

    let signer1 = DeviceSigner::new(dev1_id, 1);
    let signer2 = DeviceSigner::new(dev2_id, 2);
    let pk1 = signer1.transport_public_key();
    let pk2 = signer2.transport_public_key();
    net.register_chat_device_with_id(A, dev1_id, pk1);
    net.register_chat_device_with_id(A, dev2_id, pk2);

    let published = Arc::new(Mutex::new(Vec::new()));
    let mut b1 = backends(&net, &clock, A);
    b1.publishers.push(Box::new(RecordingPromotionPublisher {
        inner: Box::new(net.ds_publisher(A)),
        published: published.clone(),
    }));

    let mut phone = block_on(Labyrinth::initialize(A, Box::new(signer1), b1)).unwrap();
    let raw_shares = MemoryShares::new(A);
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(
        PqTransitShareStore {
            did: A.to_owned(),
            inner: raw_shares.clone(),
        },
    ))));

    // Genesis publication carried a valid PARTRIDGE-PROMOTE-V1 signature.
    {
        let log = published.lock().unwrap();
        assert_eq!(log.len(), 1);
        let (rec, sig) = &log[0];
        let ep0 = rec.to_public().unwrap();
        let sig = sig.expect("genesis publish emits promotionSig");
        verify_promotion_sig(A, dev1_id, &pk1, &ep0.head, None, &ep0.keys.sig.0, &sig).unwrap();
    }

    // Create a V3 recovery code backed by PQ transit share store and restore on dev2.
    let setup = block_on(phone.create_recovery_code(Mechanism::Code)).unwrap();
    assert_eq!(setup.code.version(), CodeVersion::V3);

    let mut b2 = backends(&net, &clock, A);
    b2.publishers.push(Box::new(RecordingPromotionPublisher {
        inner: Box::new(net.ds_publisher(A)),
        published: published.clone(),
    }));
    let (laptop, _) = block_on(Labyrinth::restore_with_recovery_code_shared(
        A,
        setup.code.as_str(),
        Box::new(signer2),
        b2,
        Some(RecoveryShares::read_write(Box::new(PqTransitShareStore {
            did: A.to_owned(),
            inner: raw_shares,
        }))),
    ))
    .unwrap();

    // Chained epoch 2 publication emitted promotionSig bound to (A, dev2_id, pk2, ep2.head).
    let log = published.lock().unwrap();
    let ep0 = log[0].0.to_public().unwrap();
    let ep1 = log
        .iter()
        .find(|(r, _)| r.current.epoch_number == 1)
        .expect("epoch 1 published by V3 code setup")
        .0
        .to_public()
        .unwrap();
    let (last_rec, last_sig) = log.last().expect("chained epoch 2 published by restore");
    let ep2 = last_rec.to_public().unwrap();
    assert_eq!(ep2.seq, 2);
    let sig2 = last_sig.expect("chained publish emits promotionSig");
    verify_promotion_sig(
        A,
        dev2_id,
        &pk2,
        &ep2.head,
        Some(&ep1.keys.sig.0),
        &ep2.keys.sig.0,
        &sig2,
    )
    .unwrap();

    // Reusable as `recoveryChainProof` for peer leaf-recovery `add` admission!
    let chain = [
        ep0.to_protocol_header(),
        ep1.to_protocol_header(),
        ep2.to_protocol_header(),
    ];
    let verified =
        verify_recovery_chain_proof(A, dev2_id, &pk2, &chain, 0, Some(&ep0.head), &sig2).unwrap();
    assert_eq!(verified.latest.seq, 2);

    // On-demand `Labyrinth::sign_promotion_sig` produces an equally valid proof.
    let (head_on_demand, sig_on_demand) = block_on(laptop.sign_promotion_sig(dev2_id)).unwrap();
    assert_eq!(head_on_demand, ep2.head);
    verify_recovery_chain_proof(A, dev2_id, &pk2, &chain, 0, Some(&ep0.head), &sig_on_demand)
        .unwrap();
}

/// Deterministic randomness: a byte counter starting at `start`.
fn counter_hook(start: u8) -> RandomFillHook {
    let next = Mutex::new(start);
    Arc::new(move |out: &mut [u8]| {
        let mut cur = next.lock().unwrap();
        for b in out.iter_mut() {
            *b = *cur;
            *cur = cur.wrapping_add(1);
        }
        Ok(())
    })
}

/// Both `promotionSig` signers draw their XEdDSA nonce from `encoding::random`,
/// so a seeded simulator run replays the same `publishEpochHead` request.
#[test]
fn promotion_sigs_replay_under_a_random_hook_and_stay_randomized_without_one() {
    let device_id = "55555555-5555-4555-8555-555555555555";
    let caller_key = DeviceSigner::new(device_id, 5).transport_public_key();

    // One client lifetime: the `promotionSig` sent with the genesis publication
    // (`EpochPublic::sign_promotion_sig`), then an on-demand one
    // (`Labyrinth::sign_promotion_sig_for_head`).
    let run = || {
        let net = MemoryBackend::new();
        let clock = TestClock::default();
        net.register_chat_device_with_id(A, device_id, caller_key);
        let published = Arc::new(Mutex::new(Vec::new()));
        let mut b = backends(&net, &clock, A);
        b.publishers.push(Box::new(RecordingPromotionPublisher {
            inner: Box::new(net.ds_publisher(A)),
            published: published.clone(),
        }));
        let signer = Box::new(DeviceSigner::new(device_id, 5));
        let client = block_on(Labyrinth::initialize(A, signer, b)).unwrap();

        let (record, sig) = published.lock().unwrap()[0].clone();
        let public = record.to_public().unwrap();
        let sent = sig.expect("genesis publish emits promotionSig");
        let (head, on_demand) = client.sign_latest_promotion_sig(device_id).unwrap();
        assert_eq!(head, public.head);
        for sig in [&sent, &on_demand] {
            let epoch_key = &public.keys.sig.0;
            verify_promotion_sig(A, device_id, &caller_key, &head, None, epoch_key, sig).unwrap();
        }
        (client, head, sent, on_demand)
    };

    let (_, head_1, sent_1, on_demand_1) = with_random_hook(counter_hook(0x41), run);
    let (client, head_2, sent_2, on_demand_2) = with_random_hook(counter_hook(0x41), run);
    assert_eq!(head_1, head_2);
    assert_eq!(sent_1, sent_2, "published promotionSig must replay");
    assert_eq!(
        on_demand_1, on_demand_2,
        "on-demand promotionSig must replay"
    );

    // Without a hook the same key signs the same transcript with fresh nonces.
    let fresh_1 = client.sign_latest_promotion_sig(device_id).unwrap().1;
    let fresh_2 = client.sign_latest_promotion_sig(device_id).unwrap().1;
    assert_ne!(fresh_1, fresh_2);

    let transport = DeviceSigner::new(device_id, 5);
    let keys = MailboxKeys::derive(&[7u8; 32], 0);
    let public = EpochPublic::sign(A, 0, &keys, [0x42; 32], None, None, &transport).unwrap();
    let sign = || {
        let sig = public
            .sign_promotion_sig(&keys.sig_secret, A, device_id, &caller_key)
            .unwrap();
        public
            .verify_promotion_sig(A, device_id, &caller_key, None, &sig)
            .unwrap();
        sig
    };
    assert_eq!(
        with_random_hook(counter_hook(0x41), sign),
        with_random_hook(counter_hook(0x41), sign)
    );
    assert_ne!(sign(), sign());

    // Malformed identities are still refused, and an entropy failure surfaces.
    for (did, id) in [("not-a-did", device_id), (A, ""), (A, "a:b"), (A, "a#b")] {
        assert!(matches!(
            public.sign_promotion_sig(&keys.sig_secret, did, id, &caller_key),
            Err(Error::Malformed(_))
        ));
    }
    let failing: RandomFillHook = Arc::new(|_: &mut [u8]| Err(Error::Rng));
    assert!(matches!(
        with_random_hook(failing, || client.sign_latest_promotion_sig(device_id)),
        Err(Error::Rng)
    ));
}

#[test]
fn pending_and_unattested_devices_are_rejected_as_current_authority() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let pending_id = "33333333-3333-4333-8333-333333333333";
    let unattested_id = "44444444-4444-4444-8444-444444444444";
    let peer_id = "88888888-8888-4888-8888-888888888888";
    let pending_signer = DeviceSigner::new(pending_id, 3);
    let unattested_signer = DeviceSigner::new(unattested_id, 4);
    let peer_signer = DeviceSigner::new(peer_id, 8);

    net.register_chat_device_with_status(
        A,
        Some(pending_id),
        pending_signer.transport_public_key(),
        ChatDeviceStatus::PendingApproval,
    );
    net.register_chat_device_with_status(
        "did:plc:unattested-acct",
        Some(unattested_id),
        unattested_signer.transport_public_key(),
        ChatDeviceStatus::Unattested,
    );
    net.register_chat_device_with_id("did:plc:peer", peer_id, peer_signer.transport_public_key());

    // DS publisher rejects `pending_approval` and `unattested` attesters (`is_current() == false`),
    // and `rotate_epoch` refuses to act without a current active verified key.
    let mut b_pending = backends(&net, &clock, A);
    b_pending.publishers.push(Box::new(net.ds_publisher(A)));
    let (mut pending_lab, pending_unfinished) = block_on(Labyrinth::initialize_with_report(
        A,
        Box::new(pending_signer),
        b_pending,
    ))
    .unwrap();
    assert_eq!(pending_unfinished, Some(Error::Unattested));
    assert_eq!(
        block_on(pending_lab.rotate_epoch()).unwrap_err(),
        Error::Unattested
    );

    let mut b_unatt = backends(&net, &clock, "did:plc:unattested-acct");
    b_unatt
        .publishers
        .push(Box::new(net.ds_publisher("did:plc:unattested-acct")));
    let (mut unatt_lab, unatt_unfinished) = block_on(Labyrinth::initialize_with_report(
        "did:plc:unattested-acct",
        Box::new(unattested_signer),
        b_unatt,
    ))
    .unwrap();
    assert_eq!(unatt_unfinished, Some(Error::Unattested));
    assert_eq!(
        block_on(unatt_lab.rotate_epoch()).unwrap_err(),
        Error::Unattested
    );

    // A peer resolving a roster refuses to address MEKs to `pending_approval` or `unattested` epochs.
    let mut peer = block_on(Labyrinth::initialize(
        "did:plc:peer",
        Box::new(peer_signer),
        backends(&net, &clock, "did:plc:peer"),
    ))
    .unwrap();
    let roster =
        block_on(peer.resolve_roster(&["did:plc:peer", A, "did:plc:unattested-acct"])).unwrap();
    assert_eq!(roster.len(), 1);
    assert_eq!(roster[0].0, "did:plc:peer");
}

#[test]
fn passkey_rp_id_creation_inspection_and_filtering() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let dev_id = "55555555-5555-4555-8555-555555555555";
    let signer = DeviceSigner::new(dev_id, 5);
    net.register_chat_device_with_id(A, dev_id, signer.transport_public_key());

    let mut phone = block_on(Labyrinth::initialize(
        A,
        Box::new(signer),
        backends(&net, &clock, A),
    ))
    .unwrap();
    let store = MemoryShares::new(A);
    phone.set_recovery_shares(Some(RecoveryShares::read_write(store.boxed())));

    let catbird_setup = block_on(phone.create_passkey_recovery_with_rp_id(
        &[0xaa; 32],
        b"cred-catbird",
        Some("passkey.catbird.blue"),
    ))
    .unwrap();
    let third_party_setup = block_on(phone.create_passkey_recovery_with_rp_id(
        &[0xbb; 32],
        b"cred-other",
        Some("auth.thirdparty.example"),
    ))
    .unwrap();
    assert_eq!(catbird_setup.code.version(), CodeVersion::V3);
    assert_eq!(third_party_setup.code.version(), CodeVersion::V3);

    // Invalid rpId fails closed.
    assert!(
        block_on(phone.create_passkey_recovery_with_rp_id(
            &[0xcc; 32],
            b"cred-bad",
            Some("INVALID UPPERCASE"),
        ))
        .is_err()
    );

    let methods = block_on(phone.list_recovery_methods()).unwrap();
    assert_eq!(methods.len(), 2);
    assert!(methods.iter().any(
        |m| m.vdevice_id == catbird_setup.vdevice_id && m.matches_rp_id("passkey.catbird.blue")
    ));
    assert!(
        methods
            .iter()
            .any(|m| m.vdevice_id == third_party_setup.vdevice_id
                && m.matches_rp_id("auth.thirdparty.example"))
    );

    let bundles = block_on(net.mailbox(A).list_virtual_devices()).unwrap();
    let catbird_only = passkey_bundles_for_rp_id(&bundles, "passkey.catbird.blue");
    assert_eq!(catbird_only.len(), 1);
    let info = inspect_passkey_bundle(A, catbird_only[0])
        .unwrap()
        .expect("passkey info");
    assert_eq!(info.rp_id.as_deref(), Some("passkey.catbird.blue"));
    assert_eq!(info.credential_id, b"cred-catbird");
    assert_eq!(
        list_passkey_bundles_for_rp_id(A, &bundles, "auth.thirdparty.example").len(),
        1
    );
    assert!(list_passkey_bundles_for_rp_id(A, &bundles, "unrelated.example").is_empty());
}

#[test]
fn otc_initiator_persists_across_processes() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let dev1 = DeviceSigner::new("66666666-6666-4666-8666-666666666666", 6);
    let dev2 = DeviceSigner::new("77777777-7777-4777-8777-777777777777", 7);
    net.register_chat_device_with_id(A, &dev1.device_id, dev1.transport_public_key());
    net.register_chat_device_with_id(A, &dev2.device_id, dev2.transport_public_key());

    let mut phone = block_on(Labyrinth::initialize(
        A,
        Box::new(dev1),
        backends(&net, &clock, A),
    ))
    .unwrap();
    let mut offer = phone.otc_offer().unwrap();
    let code = OneTimeCode::parse(offer.code().as_str()).unwrap();
    let (initiator, hello) = Initiator::start(&code, A).unwrap();
    let persisted_secret = initiator.to_secret_bytes();
    drop(initiator);

    let reply = block_on(phone.otc_respond(&mut offer, &hello)).unwrap();
    let restored_initiator = Initiator::from_secret_bytes(&persisted_secret).unwrap();
    let (laptop, _) = block_on(Labyrinth::enroll_via_otc(
        A,
        restored_initiator,
        &reply.message,
        &reply.sealed_payload,
        Box::new(dev2),
        backends(&net, &clock, A),
    ))
    .unwrap();
    assert_eq!(laptop.latest_epoch(), 1);
}

/// Directory wrapper mirroring S3 `mls-ds` `getChatDeviceKeys`, which filters
/// `d.status = 'active'` and omits `pending_approval` devices.
struct ActiveOnlyDirectory {
    inner: Box<dyn MailboxDirectory>,
}

#[async_trait::async_trait]
impl MailboxDirectory for ActiveOnlyDirectory {
    async fn latest(
        &self,
        did: &str,
    ) -> labyrinth::Result<Option<labyrinth::mailbox::EpochPublic>> {
        self.inner.latest(did).await
    }

    async fn epoch(
        &self,
        did: &str,
        seq: u64,
    ) -> labyrinth::Result<Option<labyrinth::mailbox::EpochPublic>> {
        self.inner.epoch(did, seq).await
    }

    async fn epoch_chain(
        &self,
        did: &str,
    ) -> labyrinth::Result<Option<(Vec<labyrinth::protocol::EpochPublicHeader>, u64)>> {
        self.inner.epoch_chain(did).await
    }

    async fn device_transport_keys(&self, did: &str) -> labyrinth::Result<Vec<ChatDeviceKey>> {
        Ok(self
            .inner
            .device_transport_keys(did)
            .await?
            .into_iter()
            .filter(ChatDeviceKey::is_current)
            .collect())
    }

    async fn member_device_keys(
        &self,
        thread_id: &str,
        did: &str,
    ) -> labyrinth::Result<Option<Vec<MemberDeviceKey>>> {
        self.inner.member_device_keys(thread_id, did).await
    }

    async fn sequencer_receipt_key(
        &self,
        thread_id: &str,
    ) -> labyrinth::Result<Option<SequencerReceiptKey>> {
        self.inner.sequencer_receipt_key(thread_id).await
    }
}

struct NoDeviceIdSigner(SigningKey);

impl TransportSigner for NoDeviceIdSigner {
    fn transport_public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    fn sign_transport(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }
}

#[test]
fn pending_approval_devices_promote_via_recovery_and_otc_with_active_only_directory() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();

    let dev1_id = "10000000-0000-4000-8000-000000000001";
    let dev2_id = "20000000-0000-4000-8000-000000000002";
    let dev3_id = "30000000-0000-4000-8000-000000000003";
    let dev_revoked_id = "40000000-0000-4000-8000-000000000004";
    let dev_unatt_id = "50000000-0000-4000-8000-000000000005";
    let dev_nosig_id = "60000000-0000-4000-8000-000000000006";

    let dev1 = DeviceSigner::new(dev1_id, 11);
    let dev2 = DeviceSigner::new(dev2_id, 12);
    let dev3 = DeviceSigner::new(dev3_id, 13);
    let dev_revoked = DeviceSigner::new(dev_revoked_id, 14);
    let dev_unatt = DeviceSigner::new(dev_unatt_id, 15);
    let dev_nosig = NoDeviceIdSigner(SigningKey::from_bytes(&[16; 32]));

    let pk2 = dev2.transport_public_key();
    let pk3 = dev3.transport_public_key();
    let pk_nosig = dev_nosig.transport_public_key();

    net.register_chat_device_with_id(A, dev1_id, dev1.transport_public_key());
    net.register_chat_device_with_status(A, Some(dev2_id), pk2, ChatDeviceStatus::PendingApproval);
    net.register_chat_device_with_status(A, Some(dev3_id), pk3, ChatDeviceStatus::PendingApproval);
    net.register_chat_device_with_id(A, dev_revoked_id, dev_revoked.transport_public_key());
    net.remove_chat_device(A, dev_revoked.transport_public_key(), 100);
    net.register_chat_device_with_status(
        A,
        Some(dev_unatt_id),
        dev_unatt.transport_public_key(),
        ChatDeviceStatus::Unattested,
    );
    net.register_chat_device_with_status(
        A,
        Some(dev_nosig_id),
        pk_nosig,
        ChatDeviceStatus::PendingApproval,
    );

    let mut b1 = backends(&net, &clock, A);
    b1.publishers.push(Box::new(net.ds_publisher(A)));
    let mut phone = block_on(Labyrinth::initialize(A, Box::new(dev1), b1)).unwrap();

    let shares = MemoryShares::new(A);
    phone.set_recovery_shares(Some(RecoveryShares::read_write(shares.boxed())));
    let setup = block_on(phone.create_recovery_code(Mechanism::Code)).unwrap();
    assert_eq!(setup.code.version(), CodeVersion::V3);

    // Revoked and unattested callers fail closed immediately on recovery restore.
    assert_eq!(
        block_on(Labyrinth::restore_with_recovery_code_shared(
            A,
            setup.code.as_str(),
            Box::new(dev_revoked),
            backends(&net, &clock, A),
            Some(RecoveryShares::read_write(shares.boxed())),
        ))
        .err(),
        Some(Error::Unattested)
    );
    assert_eq!(
        block_on(Labyrinth::restore_with_recovery_code_shared(
            A,
            setup.code.as_str(),
            Box::new(dev_unatt),
            backends(&net, &clock, A),
            Some(RecoveryShares::read_write(shares.boxed())),
        ))
        .err(),
        Some(Error::Unattested)
    );

    // S1/S3 recovery restore: `dev2` is `PendingApproval` AND absent from the
    // active-only `getChatDeviceKeys` directory, yet restores `E0 -> E1`, emits
    // `promotionSig`, and is atomically promoted to `Active` by `MemoryDsPublisher`.
    let mut b2 = backends(&net, &clock, A);
    b2.directory = Box::new(ActiveOnlyDirectory {
        inner: Box::new(net.directory()),
    });
    b2.publishers.push(Box::new(net.ds_publisher(A)));
    let (mut laptop, enroll2) = block_on(Labyrinth::restore_with_recovery_code_shared(
        A,
        setup.code.as_str(),
        Box::new(dev2),
        b2,
        Some(RecoveryShares::read_write(shares.boxed())),
    ))
    .unwrap();
    assert_eq!(enroll2.unfinished, None);
    assert_eq!(laptop.latest_epoch(), 2);
    assert!(
        block_on(net.directory().device_transport_keys(A))
            .unwrap()
            .iter()
            .any(|k| k.key == pk2 && k.is_current()),
        "dev2 must be promoted to Active by publishEpochHead(promotionSig)"
    );
    block_on(phone.sync_epochs()).unwrap();
    assert_eq!(phone.latest_epoch(), 2);

    // S1/S3 OTC enrollment: `dev3` is `PendingApproval` AND absent from the
    // active-only directory, enrolls `E2 -> E3`, and promotes to `Active`.
    let mut offer = phone.otc_offer().unwrap();
    let (init3, hello3) = Labyrinth::otc_start(A, offer.code().as_str()).unwrap();
    let reply3 = block_on(phone.otc_respond(&mut offer, &hello3)).unwrap();
    let mut b3 = backends(&net, &clock, A);
    b3.directory = Box::new(ActiveOnlyDirectory {
        inner: Box::new(net.directory()),
    });
    b3.publishers.push(Box::new(net.ds_publisher(A)));
    let (tablet, enroll3) = block_on(Labyrinth::enroll_via_otc(
        A,
        init3,
        &reply3.message,
        &reply3.sealed_payload,
        Box::new(dev3),
        b3,
    ))
    .unwrap();
    assert_eq!(enroll3.unfinished, None);
    assert_eq!(tablet.latest_epoch(), 3);
    assert!(
        block_on(net.directory().device_transport_keys(A))
            .unwrap()
            .iter()
            .any(|k| k.key == pk3 && k.is_current()),
        "dev3 must be promoted to Active by OTC publishEpochHead(promotionSig)"
    );
    block_on(laptop.sync_epochs()).unwrap();
    assert_eq!(laptop.latest_epoch(), 3);

    // A `PendingApproval` caller that omits `promotionSig` (no device_id) MUST NOT
    // be promoted on `MemoryDsPublisher`.
    let mut offer_nosig = phone.otc_offer().unwrap();
    let (init_ns, hello_ns) = Labyrinth::otc_start(A, offer_nosig.code().as_str()).unwrap();
    let reply_ns = block_on(phone.otc_respond(&mut offer_nosig, &hello_ns)).unwrap();
    let mut b_ns = backends(&net, &clock, A);
    b_ns.publishers.push(Box::new(net.ds_publisher(A)));
    let (_nosig_client, enroll_ns) = block_on(Labyrinth::enroll_via_otc(
        A,
        init_ns,
        &reply_ns.message,
        &reply_ns.sealed_payload,
        Box::new(dev_nosig),
        b_ns,
    ))
    .unwrap();
    assert_eq!(enroll_ns.unfinished, Some(Error::Unattested));
    assert!(
        !block_on(net.directory().device_transport_keys(A))
            .unwrap()
            .iter()
            .any(|k| k.key == pk_nosig && k.is_current()),
        "PendingApproval device without promotionSig must remain unpromoted"
    );
    // And `phone` syncing the unpromoted `PendingApproval` opener's epoch rejects it
    // as `Error::Unattested` in `step_forward`.
    assert_eq!(
        block_on(phone.sync_epochs()).unwrap_err(),
        Error::Unattested
    );
}
