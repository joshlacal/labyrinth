//! Integration tests verifying:
//! 1. Per-mechanism recovery re-keying (`Mechanism::Passkey`, `Mechanism::Keychain`,
//!    `Mechanism::Code`) during physical device revocation and Hard Shred compaction cuts,
//!    including loud failure when passkey re-key material / downgrade approval is missing.
//! 2. `Error::EpochUnanchored` carrying `Box<RotationReport>` directly on directory
//!    publication failures for both `revoke_device*` and `hard_shred_compaction_cut*`.
//! 3. Atomic `create_passkey_recovery_with_rp_id` staging and rollback on epoch commit
//!    failure, including 40 repeated failed attempts + 1 valid attempt against a 32-share
//!    custodian cap (`MAX_SHARES_PER_DID`).
//! 4. `Labyrinth::reconcile_recovery_shares` cleaning only locally tracked
//!    virtual device shares/bundles after interrupted setups.

#[path = "support/net.rs"]
mod net;
#[path = "support/shares.rs"]
mod shares;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use futures::FutureExt as _;
use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::client::{
    Clock as _, Labyrinth, PasskeyRekeyMaterial, RecoveryRekeyAction, RecoveryRekeyPlan, StateSink,
};
use labyrinth::records::MailboxKeysRecord;
use labyrinth::recovery_share::{RecoveryShare, RecoveryShares, ShareStore};
use labyrinth::store::memory::MemoryBackend;
use labyrinth::store::{KeyPublisher, MailboxStore, TimeRange};
use labyrinth::vault_key_table::VaultKeyTable;
use labyrinth::virtual_device::Mechanism;
use net::{A, B, Faulty, T, TestClock, backends, backends_with, init, sibling, signer, tpub};
use shares::MemoryShares;

const MAX_SHARES_PER_DID: usize = 32;

#[derive(Clone, Default)]
struct Journal {
    entries: Arc<Mutex<BTreeMap<[u8; 16], u64>>>,
    fail: Arc<AtomicBool>,
}

impl StateSink for Journal {
    fn save_state(&self, _: &[u8]) -> labyrinth::Result<()> {
        Ok(())
    }

    fn staged_recovery_shares(&self) -> labyrinth::Result<BTreeMap<[u8; 16], u64>> {
        Ok(self.entries.lock().unwrap().clone())
    }

    fn checkpoint_recovery_share(&self, id: [u8; 16], epoch: Option<u64>) -> labyrinth::Result<()> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(Error::Backend("journal unavailable".into()));
        }
        let mut entries = self.entries.lock().unwrap();
        if let Some(epoch) = epoch {
            entries.insert(id, epoch);
        } else {
            entries.remove(&id);
        }
        Ok(())
    }
}

/// `ShareStore` enforcing the exact `MAX_SHARES_PER_DID` (32) custodian limit
/// from `labyrinth-recovery` (`HTTP 429 RecoveryShareLimitReached`) and
/// optionally supporting `list_shares`.
#[derive(Clone)]
struct CappedShareStore {
    inner: MemoryShares,
    tracked: Arc<Mutex<BTreeMap<[u8; 16], Mechanism>>>,
    support_list: bool,
}

impl CappedShareStore {
    fn new(did: &str, support_list: bool) -> Self {
        Self {
            inner: MemoryShares::new(did),
            tracked: Arc::new(Mutex::new(BTreeMap::new())),
            support_list,
        }
    }

    fn count(&self) -> usize {
        self.tracked.lock().unwrap().len()
    }

    fn has_share(&self, vid: &[u8; 16]) -> bool {
        self.tracked.lock().unwrap().contains_key(vid)
    }

    fn mechanism_of(&self, vid: &[u8; 16]) -> Option<Mechanism> {
        self.tracked.lock().unwrap().get(vid).copied()
    }
}

#[async_trait::async_trait]
impl ShareStore for CappedShareStore {
    async fn put_share(
        &self,
        vdevice_id: &[u8; 16],
        share: &RecoveryShare,
        fetch_verifier: &[u8; 32],
        mechanism: Mechanism,
    ) -> labyrinth::Result<()> {
        {
            let map = self.tracked.lock().unwrap();
            if !map.contains_key(vdevice_id) && map.len() >= MAX_SHARES_PER_DID {
                return Err(Error::Backend(
                    "HTTP 429 RecoveryShareLimitReached: maximum live recovery shares per account reached"
                        .to_owned(),
                ));
            }
        }
        self.inner
            .put_share(vdevice_id, share, fetch_verifier, mechanism)
            .await?;
        self.tracked.lock().unwrap().insert(*vdevice_id, mechanism);
        Ok(())
    }

    async fn get_share(
        &self,
        vdevice_id: &[u8; 16],
        fetch_token: &[u8; 32],
    ) -> labyrinth::Result<Option<RecoveryShare>> {
        self.inner.get_share(vdevice_id, fetch_token).await
    }

    async fn delete_share(&self, vdevice_id: &[u8; 16]) -> labyrinth::Result<()> {
        self.inner.delete_share(vdevice_id).await?;
        self.tracked.lock().unwrap().remove(vdevice_id);
        Ok(())
    }

    async fn list_shares(&self) -> labyrinth::Result<Option<Vec<[u8; 16]>>> {
        if self.support_list {
            Ok(Some(self.tracked.lock().unwrap().keys().copied().collect()))
        } else {
            Ok(None)
        }
    }
}

/// `KeyPublisher` that injects directory publication failures while letting
/// mailbox epoch commits succeed.
#[derive(Clone)]
struct FailPublisher {
    fail_publish: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl KeyPublisher for FailPublisher {
    async fn publish(&self, _rec: &MailboxKeysRecord) -> labyrinth::Result<()> {
        if self.fail_publish.load(Ordering::SeqCst) {
            return Err(Error::Backend("simulated directory outage".into()));
        }
        Ok(())
    }
}

fn queue_outgoing(
    client: &mut Labyrinth,
    thread_id: &str,
    dids: &[&str],
    message_id: &str,
    ts: u64,
    plaintext: &[u8],
) {
    let resolved = block_on(client.resolve_roster(dids)).unwrap();
    block_on(client.archive_outgoing(thread_id, &resolved, message_id, ts, plaintext)).unwrap();
}

#[test]
fn physical_revocation_preserves_passkey_and_keychain_and_fails_loudly_without_plan() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, true);

    let mut phone = init(&net, &clock, A, 1);
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    let _bob = init(&net, &clock, B, 2);

    let old_prf = [0x11u8; 32];
    let old_cred = b"cred-old-passkey";
    let old_rp_id = "passkey.catbird.blue";
    let old_passkey =
        block_on(phone.create_passkey_recovery_with_rp_id(&old_prf, old_cred, Some(old_rp_id)))
            .unwrap();
    let old_keychain = block_on(phone.create_recovery_code(Mechanism::Keychain)).unwrap();
    assert_eq!(shares.count(), 1); // Passkey uses V3 share; Keychain uses V2.

    let mut laptop = sibling(&net, &clock, &mut phone, 3);
    laptop.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    block_on(phone.sync_epochs()).unwrap();

    queue_outgoing(&mut phone, T, &[A, B], "m-1", 100, b"before revoke");
    block_on(phone.flush()).unwrap();

    // Remove `phone` from chat devices and attempt revocation without a plan.
    net.remove_chat_device(A, tpub(1), clock.now_ms() + 1);
    clock.advance(10);
    let phone_key = phone.device_public().device_key_pub;
    assert_eq!(
        block_on(laptop.revoke_device(&phone_key)).unwrap_err(),
        Error::RecoveryRekeyRequired
    );
    // The SDK's printable receipt cannot deliver a Keychain secret.
    assert_eq!(
        block_on(
            laptop.revoke_device_with_plan(
                &phone_key,
                &RecoveryRekeyPlan::single_code_with_receipt()
            )
        )
        .unwrap_err(),
        Error::RecoveryRekeyRequired
    );
    // Missing material is a preflight error, not an interrupted revocation.
    assert_eq!(laptop.pending_revocation_devices().count(), 0);
    let record = block_on(net.mailbox(A).get_device(&phone_key))
        .unwrap()
        .unwrap();
    assert!(record.revoked_at.is_none() && record.revocation.is_none());
    // Old recovery methods and shares MUST remain untouched on loud failure.
    assert!(shares.has_share(&old_passkey.vdevice_id));
    assert_eq!(shares.count(), 1);
    assert_eq!(block_on(laptop.list_recovery_methods()).unwrap().len(), 2);

    // Supply fresh WebAuthn PRF output and rp_id for the passkey; keychain is
    // preserved automatically by default.
    let new_prf = [0x22u8; 32];
    let new_cred = b"cred-new-passkey";
    let new_rp_id = "passkey.catbird.blue";
    let mat =
        PasskeyRekeyMaterial::new(&new_prf, new_cred.to_vec(), Some(new_rp_id.to_owned())).unwrap();
    let plan = RecoveryRekeyPlan::new().with_passkey(old_passkey.vdevice_id, mat);
    let rot = block_on(laptop.revoke_device_with_plan(&phone_key, &plan)).unwrap();

    assert_eq!(rot.invalidated_recovery_methods.len(), 2);
    assert!(rot.unreplaced_recovery_methods.is_empty());
    assert_eq!(rot.rekeyed_recoveries.len(), 2);

    let new_passkey = rot
        .rekeyed_recoveries
        .iter()
        .find(|r| r.mechanism == Mechanism::Passkey)
        .expect("replacement passkey must be minted");
    assert_eq!(new_passkey.replaced_vdevice_id, old_passkey.vdevice_id);
    assert_eq!(new_passkey.rp_id.as_deref(), Some(new_rp_id));

    let new_keychain = rot
        .rekeyed_recoveries
        .iter()
        .find(|r| r.mechanism == Mechanism::Keychain)
        .expect("replacement keychain must be minted");
    assert_eq!(new_keychain.replaced_vdevice_id, old_keychain.vdevice_id);

    // Old share is deleted after commit; new passkey share is stored with Mechanism::Passkey.
    assert!(!shares.has_share(&old_passkey.vdevice_id));
    assert!(shares.has_share(&new_passkey.setup.vdevice_id));
    assert_eq!(
        shares.mechanism_of(&new_passkey.setup.vdevice_id),
        Some(Mechanism::Passkey)
    );
    assert_eq!(shares.count(), 1);

    // Active recovery methods preserve BOTH Passkey (with rp_id) and Keychain.
    let active = block_on(laptop.list_recovery_methods()).unwrap();
    assert_eq!(active.len(), 2);
    let active_pk = active
        .iter()
        .find(|m| m.mechanism == Mechanism::Passkey)
        .expect("active passkey");
    assert_eq!(active_pk.rp_id.as_deref(), Some(new_rp_id));
    assert_eq!(
        active_pk.passkey_credential_id.as_deref(),
        Some(new_cred.as_slice())
    );
    assert!(active.iter().any(|m| m.mechanism == Mechanism::Keychain));

    // Restoring with the NEW passkey works end-to-end.
    net.register_chat_device(A, tpub(4));
    let (mut restored_pk, _) = block_on(Labyrinth::restore_with_passkey_shared(
        A,
        &new_prf,
        new_cred,
        Box::new(signer(4)),
        backends(&net, &clock, A),
        Some(RecoveryShares::read_write(Box::new(shares.clone()))),
    ))
    .unwrap();
    let hist = block_on(restored_pk.load_thread(T, TimeRange::ALL)).unwrap();
    assert_eq!(hist.messages.len(), 1);
    assert_eq!(hist.messages[0].frame.as_slice(), b"before revoke");

    // Restoring with the NEW keychain code also works end-to-end.
    net.register_chat_device(A, tpub(5));
    let (mut restored_kc, _) = block_on(Labyrinth::restore_with_recovery_code(
        A,
        new_keychain.setup.code.as_str(),
        Box::new(signer(5)),
        backends(&net, &clock, A),
    ))
    .unwrap();
    let hist_kc = block_on(restored_kc.load_thread(T, TimeRange::ALL)).unwrap();
    assert_eq!(hist_kc.messages.len(), 1);
}

#[test]
fn hard_shred_compaction_cut_retargets_all_approved_mechanisms_and_deletes_old_only_after_commit() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, true);
    let faulty = Faulty::new(net.mailbox(A));
    net.register_chat_device(A, tpub(1));

    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends_with(&net, &clock, A, Box::new(faulty.clone()), vec![]),
    ))
    .unwrap();
    alice.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));

    let old_prf = [0x33u8; 32];
    let old_passkey = block_on(alice.create_passkey_recovery_with_rp_id(
        &old_prf,
        b"cred-shred-old",
        Some("passkey.catbird.blue"),
    ))
    .unwrap();
    let old_keychain = block_on(alice.create_recovery_code(Mechanism::Keychain)).unwrap();
    let old_code = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    assert_eq!(shares.count(), 2); // Passkey + Code

    let table = VaultKeyTable::new();

    // Without a plan, compaction cut fails loudly because a Passkey is active.
    assert_eq!(
        block_on(alice.hard_shred_compaction_cut(&table)).unwrap_err(),
        Error::RecoveryRekeyRequired
    );
    assert_eq!(shares.count(), 2);

    let new_prf = [0x44u8; 32];
    let mat = PasskeyRekeyMaterial::new(
        &new_prf,
        b"cred-shred-new".to_vec(),
        Some("passkey.catbird.blue".to_owned()),
    )
    .unwrap();
    let plan = RecoveryRekeyPlan::new().with_passkey(old_passkey.vdevice_id, mat);

    // Inject mailbox commit failure: pre-cut bundles and shares MUST NOT be deleted,
    // and newly staged shares/bundles MUST be rolled back!
    faulty.fail_epochs.store(true, Ordering::SeqCst);
    assert!(matches!(
        block_on(alice.hard_shred_compaction_cut_with_plan(&table, &plan)),
        Err(Error::Backend(_))
    ));
    assert!(shares.has_share(&old_passkey.vdevice_id));
    assert!(shares.has_share(&old_code.vdevice_id));
    assert_eq!(shares.count(), 2);
    assert_eq!(
        block_on(net.mailbox(A).list_virtual_devices())
            .unwrap()
            .len(),
        3
    );

    // Allow commit to succeed: all 3 mechanisms re-targeted to epoch k+1,
    // pre-cut bundles and shares deleted only after commit.
    faulty.fail_epochs.store(false, Ordering::SeqCst);
    let report = block_on(alice.hard_shred_compaction_cut_with_plan(&table, &plan)).unwrap();
    assert_eq!(report.invalidated_recovery_methods.len(), 3);
    assert!(report.unreplaced_recovery_methods.is_empty());
    assert_eq!(report.rekeyed_recoveries.len(), 3);
    assert!(!shares.has_share(&old_passkey.vdevice_id));
    assert!(!shares.has_share(&old_code.vdevice_id));
    assert_eq!(shares.count(), 2); // New Passkey + New Code

    let active = block_on(alice.list_recovery_methods()).unwrap();
    assert_eq!(active.len(), 3);
    assert!(active.iter().any(|m| m.mechanism == Mechanism::Passkey));
    assert!(active.iter().any(|m| m.mechanism == Mechanism::Keychain));
    assert!(active.iter().any(|m| m.mechanism == Mechanism::Code));
    assert!(active.iter().all(|m| {
        m.vdevice_id != old_passkey.vdevice_id
            && m.vdevice_id != old_keychain.vdevice_id
            && m.vdevice_id != old_code.vdevice_id
    }));
}

#[test]
fn directory_outage_returns_full_rotation_report_inside_epoch_unanchored() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, true);
    let fail_publish = Arc::new(AtomicBool::new(false));
    let publisher = FailPublisher {
        fail_publish: fail_publish.clone(),
    };
    net.register_chat_device(A, tpub(1));

    let mut phone = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends_with(
            &net,
            &clock,
            A,
            Box::new(net.mailbox(A)),
            vec![Box::new(publisher)],
        ),
    ))
    .unwrap();
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    let laptop = sibling(&net, &clock, &mut phone, 2);
    block_on(phone.sync_epochs()).unwrap();

    let _code = block_on(phone.create_recovery_code(Mechanism::Code)).unwrap();
    let _kc = block_on(phone.create_recovery_code(Mechanism::Keychain)).unwrap();

    // Simulate directory outage during `revoke_device`.
    net.remove_chat_device(A, tpub(2), clock.now_ms() + 1);
    clock.advance(10);
    fail_publish.store(true, Ordering::SeqCst);
    let laptop_key = laptop.device_public().device_key_pub;
    let err = block_on(phone.revoke_device(&laptop_key)).unwrap_err();
    match err {
        Error::EpochUnanchored { seq, report, .. } => {
            assert_eq!(seq, report.new_epoch);
            assert!(report.rekeyed_recovery.is_some());
            assert_eq!(report.rekeyed_recoveries.len(), 2);
            assert!(
                report
                    .rekeyed_recoveries
                    .iter()
                    .any(|r| r.mechanism == Mechanism::Code)
            );
            assert!(
                report
                    .rekeyed_recoveries
                    .iter()
                    .any(|r| r.mechanism == Mechanism::Keychain)
            );
        }
        other => panic!("expected Error::EpochUnanchored, got {other:?}"),
    }

    // Retry directory publication after outage clears.
    fail_publish.store(false, Ordering::SeqCst);
    block_on(phone.retry_pending_directory_publication()).unwrap();

    // Simulate directory outage during `hard_shred_compaction_cut`.
    let table = VaultKeyTable::new();
    fail_publish.store(true, Ordering::SeqCst);
    let err = block_on(phone.hard_shred_compaction_cut(&table)).unwrap_err();
    match err {
        Error::EpochUnanchored { seq, report, .. } => {
            assert_eq!(seq, report.new_epoch);
            assert!(report.rekeyed_recovery.is_some());
            assert_eq!(report.rekeyed_recoveries.len(), 2);
        }
        other => panic!("expected Error::EpochUnanchored, got {other:?}"),
    }
}

#[test]
fn failed_passkey_setup_rolls_back_and_survives_40_failures_under_32_share_cap() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, true);
    let faulty = Faulty::new(net.mailbox(A));
    net.register_chat_device(A, tpub(1));

    let mut phone = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends_with(&net, &clock, A, Box::new(faulty.clone()), vec![]),
    ))
    .unwrap();
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));

    let prf = [0x55u8; 32];
    let cred = b"cred-atomic-retry";
    let rp_id = "passkey.catbird.blue";

    // Repeat 40 failed passkey setup attempts (exceeding MAX_SHARES_PER_DID = 32).
    faulty.fail_epochs.store(true, Ordering::SeqCst);
    for attempt in 0..40 {
        let err = block_on(phone.create_passkey_recovery_with_rp_id(&prf, cred, Some(rp_id)))
            .unwrap_err();
        assert!(
            matches!(err, Error::Backend(_)),
            "attempt {attempt}: unexpected error {err:?}"
        );
        assert_eq!(
            shares.count(),
            0,
            "attempt {attempt}: custodian share count must remain 0 after rollback"
        );
        assert!(
            block_on(net.mailbox(A).list_virtual_devices())
                .unwrap()
                .is_empty(),
            "attempt {attempt}: staged virtual device bundle must be removed on rollback"
        );
        assert!(phone.staged_recovery_shares().is_empty());
    }

    // Attempt 41 succeeds without hitting HTTP 429 RecoveryShareLimitReached!
    faulty.fail_epochs.store(false, Ordering::SeqCst);
    let setup = block_on(phone.create_passkey_recovery_with_rp_id(&prf, cred, Some(rp_id)))
        .expect("41st passkey setup must succeed without hitting 32-share cap");
    assert_eq!(shares.count(), 1);
    assert!(shares.has_share(&setup.vdevice_id));
    assert_eq!(
        shares.mechanism_of(&setup.vdevice_id),
        Some(Mechanism::Passkey)
    );

    // Verify the newly created passkey restores the account.
    net.register_chat_device(A, tpub(2));
    let (restored, _) = block_on(Labyrinth::restore_with_passkey_shared(
        A,
        &prf,
        cred,
        Box::new(signer(2)),
        backends(&net, &clock, A),
        Some(RecoveryShares::read_write(Box::new(shares.clone()))),
    ))
    .unwrap();
    assert_eq!(restored.latest_epoch(), phone.latest_epoch() + 1);
}

#[test]
fn reconcile_only_deletes_shares_owned_by_an_interrupted_setup() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, true);

    let mut phone = init(&net, &clock, A, 1);
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));

    // Create one legitimate active passkey recovery method.
    let active_pk = block_on(phone.create_passkey_recovery_with_rp_id(
        &[0x66u8; 32],
        b"cred-active",
        Some("passkey.catbird.blue"),
    ))
    .unwrap();
    assert_eq!(shares.count(), 1);

    // Only one failed setup belongs to this client.
    // 1. A locally tracked staged share ID (e.g. rollback failed during outage).
    let tracked_orphan = [0xAAu8; 16];
    let share_a = RecoveryShare::generate().unwrap();
    block_on(shares.put_share(&tracked_orphan, &share_a, &[1u8; 32], Mechanism::Passkey)).unwrap();
    phone.track_staged_recovery_share(tracked_orphan).unwrap();

    // 2. An unknown share could be another device's in-progress enrollment.
    let unreferenced_orphan = [0xBBu8; 16];
    let share_b = RecoveryShare::generate().unwrap();
    block_on(shares.put_share(
        &unreferenced_orphan,
        &share_b,
        &[2u8; 32],
        Mechanism::Passkey,
    ))
    .unwrap();
    assert_eq!(shares.count(), 3);

    // Reconciliation must not race with enrollment on another device.
    let removed = block_on(phone.reconcile_recovery_shares()).unwrap();
    assert_eq!(removed, 1);
    assert_eq!(shares.count(), 2);
    assert!(shares.has_share(&active_pk.vdevice_id));
    assert!(!shares.has_share(&tracked_orphan));
    assert!(shares.has_share(&unreferenced_orphan));
    assert!(phone.staged_recovery_shares().is_empty());
}

#[test]
fn explicit_drop_without_replacement_records_unreplaced_method() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, true);

    let mut phone = init(&net, &clock, A, 1);
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    let old_pk = block_on(phone.create_passkey_recovery_with_rp_id(
        &[0x77u8; 32],
        b"cred-drop",
        Some("passkey.catbird.blue"),
    ))
    .unwrap();
    let mut laptop = sibling(&net, &clock, &mut phone, 2);
    laptop.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));

    net.remove_chat_device(A, tpub(1), clock.now_ms() + 1);
    clock.advance(10);
    let plan = RecoveryRekeyPlan::new().with_action(
        old_pk.vdevice_id,
        RecoveryRekeyAction::DropWithoutReplacement,
    );
    let rot =
        block_on(laptop.revoke_device_with_plan(&phone.device_public().device_key_pub, &plan))
            .unwrap();

    assert_eq!(rot.invalidated_recovery_methods.len(), 1);
    assert_eq!(rot.unreplaced_recovery_methods.len(), 1);
    assert_eq!(
        rot.unreplaced_recovery_methods[0].vdevice_id,
        old_pk.vdevice_id
    );
    assert!(rot.rekeyed_recoveries.is_empty());
    assert!(rot.rekeyed_recovery.is_none());
    assert_eq!(shares.count(), 0);
}

#[test]
fn reconciliation_preserves_a_siblings_newly_committed_passkey() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, true);
    let mut phone = init(&net, &clock, A, 1);
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    let mut laptop = sibling(&net, &clock, &mut phone, 2);
    laptop.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    block_on(phone.sync_epochs()).unwrap();
    let setup = block_on(laptop.create_passkey_recovery(&[12; 32], b"laptop")).unwrap();
    assert!(phone.latest_epoch() < laptop.latest_epoch());
    assert_eq!(block_on(phone.reconcile_recovery_shares()).unwrap(), 0);
    assert!(shares.has_share(&setup.vdevice_id));
    block_on(phone.sync_epochs()).unwrap();
    assert!(
        block_on(phone.list_recovery_methods())
            .unwrap()
            .iter()
            .any(|m| m.vdevice_id == setup.vdevice_id)
    );
}

#[test]
fn receipt_plan_reports_every_passkey_and_only_one_replacement_code() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, true);
    let mut phone = init(&net, &clock, A, 1);
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    let one = block_on(phone.create_passkey_recovery(&[11; 32], b"one")).unwrap();
    let two = block_on(phone.create_passkey_recovery(&[22; 32], b"two")).unwrap();
    block_on(phone.create_recovery_code(Mechanism::Code)).unwrap();
    let mut laptop = sibling(&net, &clock, &mut phone, 3);
    laptop.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    net.remove_chat_device(A, tpub(1), clock.now_ms() + 1);
    clock.advance(10);
    let plan = RecoveryRekeyPlan::single_code_with_receipt();
    shares.inner.fail_put(true);
    assert!(block_on(laptop.revoke_chat_device_with_plan(&tpub(1), &plan)).is_err());
    assert_eq!(laptop.pending_revocation_devices().count(), 1);
    assert_eq!(shares.count(), 3);
    shares.inner.fail_put(false);
    let report = block_on(laptop.finish_pending_revocations_with_plan(&plan))
        .unwrap()
        .unwrap();
    assert_eq!(report.rekeyed_recoveries.len(), 1);
    assert_eq!(report.rekeyed_recoveries[0].mechanism, Mechanism::Code);
    assert_eq!(
        report.rekeyed_recovery.as_ref(),
        Some(&report.rekeyed_recoveries[0].setup)
    );
    for id in [one.vdevice_id, two.vdevice_id] {
        assert!(
            report
                .invalidated_recovery_methods
                .iter()
                .any(|m| m.vdevice_id == id)
        );
        assert!(
            report
                .unreplaced_recovery_methods
                .iter()
                .any(|m| m.vdevice_id == id)
        );
        assert!(!shares.has_share(&id));
    }
    assert_eq!(shares.count(), 1);
    assert_eq!(laptop.pending_revocation_devices().count(), 0);
    let code = report.rekeyed_recovery.as_ref().unwrap().code.as_str();
    net.register_chat_device(A, tpub(4));
    block_on(Labyrinth::restore_with_recovery_code_shared(
        A,
        code,
        Box::new(signer(4)),
        backends(&net, &clock, A),
        Some(RecoveryShares::read_write(Box::new(shares))),
    ))
    .unwrap();
}

#[test]
fn enrollment_survives_lost_commit_reply_and_unavailable_readback() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, true);
    let faulty = Faulty::new(net.mailbox(A));
    net.register_chat_device(A, tpub(1));
    let mut phone = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends_with(&net, &clock, A, Box::new(faulty.clone()), vec![]),
    ))
    .unwrap();
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    let journal = Journal::default();
    phone.set_state_sink(Box::new(journal.clone()));
    let saved = phone.export_state().unwrap();
    faulty.lose_epoch_reply.store(true, Ordering::SeqCst);
    let result = block_on(phone.create_passkey_recovery(&[32; 32], b"committed"));
    assert!(matches!(result, Err(Error::Backend(_))));
    assert_eq!(phone.staged_recovery_shares().len(), 1);
    assert_eq!(journal.staged_recovery_shares().unwrap().len(), 1);
    let mut phone = block_on(Labyrinth::from_state(
        &saved,
        A,
        Box::new(signer(1)),
        backends(&net, &clock, A),
    ))
    .unwrap();
    phone.set_state_sink(Box::new(journal.clone()));
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    assert_eq!(block_on(phone.reconcile_recovery_shares()).unwrap(), 0);
    assert!(journal.staged_recovery_shares().unwrap().is_empty());
    assert!(phone.staged_recovery_shares().is_empty());
    assert_eq!(shares.count(), 1);
    net.register_chat_device(A, tpub(2));
    block_on(Labyrinth::restore_with_passkey_shared(
        A,
        &[32; 32],
        b"committed",
        Box::new(signer(2)),
        backends(&net, &clock, A),
        Some(RecoveryShares::read_write(Box::new(shares))),
    ))
    .unwrap();
}

#[test]
fn unanchored_passkey_setup_is_reported_on_directory_outage() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, true);
    let fail_publish = Arc::new(AtomicBool::new(false));
    let publisher = FailPublisher {
        fail_publish: fail_publish.clone(),
    };
    net.register_chat_device(A, tpub(1));
    let mut phone = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends_with(
            &net,
            &clock,
            A,
            Box::new(net.mailbox(A)),
            vec![Box::new(publisher)],
        ),
    ))
    .unwrap();
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    fail_publish.store(true, Ordering::SeqCst);
    let err =
        block_on(phone.create_passkey_recovery(&[19; 32], b"awaiting-directory")).unwrap_err();
    let Error::EpochUnanchored { seq, report, .. } = err else {
        panic!("expected committed epoch")
    };
    assert_eq!(seq, phone.latest_epoch());
    let setup = report.staged_passkey_recovery.as_ref().unwrap();
    assert!(shares.has_share(&setup.vdevice_id));
    assert_eq!(phone.last_unanchored_rotation(), Some(report.as_ref()));
    fail_publish.store(false, Ordering::SeqCst);
    block_on(phone.retry_pending_directory_publication()).unwrap();
    assert_eq!(shares.count(), 1);
    assert_eq!(phone.latest_epoch(), seq);
}

#[test]
fn cleanup_requires_a_share_store_and_retains_the_bundle_until_deletion_succeeds() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, true);
    let faulty = Faulty::new(net.mailbox(A));
    net.register_chat_device(A, tpub(1));
    let mut phone = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends_with(&net, &clock, A, Box::new(faulty.clone()), vec![]),
    ))
    .unwrap();
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    let journal = Journal::default();
    phone.set_state_sink(Box::new(journal.clone()));
    let saved = phone.export_state().unwrap();
    journal.fail.store(true, Ordering::SeqCst);
    assert!(block_on(phone.create_passkey_recovery(&[23; 32], b"blocked")).is_err());
    assert!(shares.inner.log().is_empty());
    journal.fail.store(false, Ordering::SeqCst);
    faulty.fail_epochs.store(true, Ordering::SeqCst);
    shares.inner.fail_delete(true);
    assert!(block_on(phone.create_passkey_recovery(&[23; 32], b"interrupted")).is_err());
    let id = *phone.staged_recovery_shares().iter().next().unwrap();
    assert!(shares.has_share(&id));
    assert!(
        block_on(net.mailbox(A).get_virtual_device(&id))
            .unwrap()
            .is_some()
    );
    assert_eq!(journal.staged_recovery_shares().unwrap().get(&id), Some(&0));
    let mut phone = block_on(Labyrinth::from_state(
        &saved,
        A,
        Box::new(signer(1)),
        backends(&net, &clock, A),
    ))
    .unwrap();
    phone.set_state_sink(Box::new(journal.clone()));
    assert_eq!(
        block_on(phone.reconcile_recovery_shares()).unwrap_err(),
        Error::RecoveryShareUnavailable
    );
    assert!(
        block_on(net.mailbox(A).get_virtual_device(&id))
            .unwrap()
            .is_some()
    );
    shares.inner.fail_delete(false);
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    assert_eq!(block_on(phone.reconcile_recovery_shares()).unwrap(), 1);
    assert!(!shares.has_share(&id));
    assert!(
        block_on(net.mailbox(A).get_virtual_device(&id))
            .unwrap()
            .is_none()
    );
    assert!(phone.staged_recovery_shares().is_empty());
    assert_eq!(block_on(phone.reconcile_recovery_shares()).unwrap(), 0);
    assert!(journal.staged_recovery_shares().unwrap().is_empty());
}

#[test]
fn receipt_plan_never_turns_a_one_time_code_into_a_permanent_code() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let mut phone = init(&net, &clock, A, 1);
    block_on(phone.create_recovery_code(Mechanism::Otc)).unwrap();
    let mut laptop = sibling(&net, &clock, &mut phone, 3);
    net.remove_chat_device(A, tpub(1), clock.now_ms() + 1);
    clock.advance(10);
    let reports = block_on(
        laptop
            .revoke_chat_device_with_plan(&tpub(1), &RecoveryRekeyPlan::single_code_with_receipt()),
    )
    .unwrap();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].rekeyed_recovery.is_none());
    assert!(reports[0].rekeyed_recoveries.is_empty());
}

#[test]
fn code_rollback_retries_without_a_rotation_and_deletes_the_share_first() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, true);
    let faulty = Faulty::new(net.mailbox(A));
    net.register_chat_device(A, tpub(1));
    let mut phone = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends_with(&net, &clock, A, Box::new(faulty.clone()), vec![]),
    ))
    .unwrap();
    block_on(phone.rotate_epoch()).unwrap();
    let epoch = phone.latest_epoch();
    let journal = Journal::default();
    phone.set_state_sink(Box::new(journal.clone()));
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    shares.inner.fail_put(true);
    shares.inner.fail_delete(true);
    assert!(block_on(phone.create_recovery_code(Mechanism::Code)).is_err());
    let id = *phone.staged_recovery_shares().iter().next().unwrap();
    assert_eq!(journal.staged_recovery_shares().unwrap().get(&id), Some(&0));
    shares.inner.fail_put(false);
    shares.inner.fail_delete(false);
    assert_eq!(block_on(phone.reconcile_recovery_shares()).unwrap(), 1);
    assert_eq!(phone.latest_epoch(), epoch);
    assert!(journal.staged_recovery_shares().unwrap().is_empty());

    faulty.fail_next_bundle_read.store(true, Ordering::SeqCst);
    shares.inner.fail_delete(true);
    assert!(block_on(phone.create_recovery_code(Mechanism::Code)).is_err());
    let id = *phone.staged_recovery_shares().iter().next().unwrap();
    assert_eq!(journal.staged_recovery_shares().unwrap().get(&id), Some(&0));
    assert!(shares.has_share(&id));
    assert!(
        block_on(net.mailbox(A).get_virtual_device(&id))
            .unwrap()
            .is_some()
    );
    assert_eq!(phone.latest_epoch(), epoch);
}

/// What a [`HookShares`] does when its chosen share read happens.
enum Interrupt {
    /// Another handle on this device reconciles, optionally after moving to a
    /// new epoch first.
    Reconcile(Box<Labyrinth>, bool),
    /// Another handle syncs the published method, then this handle's read fails.
    SyncThenFail(Box<Labyrinth>, Arc<Mutex<Option<Box<Labyrinth>>>>),
    /// The process stops: the read never returns.
    Die,
}

/// A share store that runs an [`Interrupt`] after the `at`-th share read, to
/// place work from another handle at an exact point inside a setup.
#[derive(Clone)]
struct HookShares {
    inner: CappedShareStore,
    at: usize,
    reads: Arc<Mutex<usize>>,
    interrupt: Arc<Mutex<Option<Interrupt>>>,
}

impl HookShares {
    fn new(inner: CappedShareStore, at: usize, interrupt: Interrupt) -> Self {
        Self {
            inner,
            at,
            reads: Arc::default(),
            interrupt: Arc::new(Mutex::new(Some(interrupt))),
        }
    }
}

#[async_trait::async_trait]
impl ShareStore for HookShares {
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
        let got = self.inner.get_share(vdevice_id, fetch_token).await;
        let due = {
            let mut reads = self.reads.lock().unwrap();
            *reads += 1;
            *reads == self.at
        };
        if due {
            let interrupt = self.interrupt.lock().unwrap().take();
            match interrupt {
                Some(Interrupt::Reconcile(mut other, rotate_first)) => {
                    if rotate_first {
                        other.rotate_epoch().await?;
                    }
                    other.reconcile_recovery_shares().await?;
                }
                Some(Interrupt::SyncThenFail(mut other, slot)) => {
                    other.sync_epochs().await?;
                    *slot.lock().unwrap() = Some(other);
                    return Err(Error::Backend("share read failed".into()));
                }
                Some(Interrupt::Die) => futures::future::pending::<()>().await,
                None => {}
            }
        }
        got
    }

    async fn delete_share(&self, vdevice_id: &[u8; 16]) -> labyrinth::Result<()> {
        self.inner.delete_share(vdevice_id).await
    }
}

/// One device with two handles sharing its journal and share store.
struct TwoHandles {
    net: MemoryBackend,
    clock: TestClock,
    shares: CappedShareStore,
    journal: Journal,
    phone: Labyrinth,
    other: Option<Box<Labyrinth>>,
}

impl TwoHandles {
    fn other(&mut self) -> &mut Labyrinth {
        self.other.as_mut().unwrap()
    }

    /// Have the other handle reconcile at the first share read of the next setup.
    fn interrupt_with_reconcile(&mut self, rotate_first: bool) {
        let other = self.other.take().unwrap();
        self.hook(1, Interrupt::Reconcile(other, rotate_first));
    }

    fn hook(&mut self, at: usize, interrupt: Interrupt) {
        let hooked = HookShares::new(self.shares.clone(), at, interrupt);
        self.phone
            .set_recovery_shares(Some(RecoveryShares::read_write(Box::new(hooked))));
    }

    fn restores(&self, code: &str) -> bool {
        self.net.register_chat_device(A, tpub(7));
        block_on(Labyrinth::restore_with_recovery_code_shared(
            A,
            code,
            Box::new(signer(7)),
            backends(&self.net, &self.clock, A),
            Some(RecoveryShares::read_write(Box::new(self.shares.clone()))),
        ))
        .is_ok()
    }
}

fn two_handles() -> TwoHandles {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, false);
    let journal = Journal::default();
    let mut phone = init(&net, &clock, A, 1);
    block_on(phone.rotate_epoch()).unwrap();
    let saved = phone.export_state().unwrap();
    let mut other = block_on(Labyrinth::from_state(
        &saved,
        A,
        Box::new(signer(1)),
        backends(&net, &clock, A),
    ))
    .unwrap();
    other.set_state_sink(Box::new(journal.clone()));
    other.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    phone.set_state_sink(Box::new(journal.clone()));
    TwoHandles {
        net,
        clock,
        shares,
        journal,
        phone,
        other: Some(Box::new(other)),
    }
}

#[test]
fn reconcile_between_a_code_share_upload_and_its_commit_keeps_the_share() {
    let mut t = two_handles();
    t.interrupt_with_reconcile(false);

    let setup = block_on(t.phone.create_recovery_code(Mechanism::Code)).unwrap();

    assert!(t.shares.has_share(&setup.vdevice_id));
    assert!(t.restores(setup.code.as_str()));
}

#[test]
fn a_code_setup_left_behind_by_a_new_epoch_rolls_back_and_retries_cleanly() {
    let mut t = two_handles();
    let before = t.phone.latest_epoch();
    t.interrupt_with_reconcile(true);

    // Attempt 1 targets `before + 1`, is superseded when `other` rotates and reconciles its
    // abandoned share, rolls back its uncommitted bundle/share, syncs `before + 1`, and commits
    // a fresh recovery code in `before + 2` with zero leaked shares or bundles.
    let setup = block_on(t.phone.create_recovery_code(Mechanism::Code)).unwrap();

    assert_eq!(t.phone.latest_epoch(), before + 2);
    assert_eq!(t.shares.count(), 1);
    assert!(t.shares.has_share(&setup.vdevice_id));
    assert_eq!(
        block_on(t.net.mailbox(A).list_virtual_devices())
            .unwrap()
            .len(),
        1
    );
    assert!(t.journal.staged_recovery_shares().unwrap().is_empty());
    assert!(t.restores(setup.code.as_str()));
}

#[test]
fn a_code_setup_that_dies_before_commit_is_cleared_after_the_next_epoch() {
    let mut t = two_handles();
    t.hook(1, Interrupt::Die);
    assert!(
        t.phone
            .create_recovery_code(Mechanism::Code)
            .now_or_never()
            .is_none()
    );
    assert_eq!(t.shares.count(), 1);

    assert_eq!(block_on(t.other().reconcile_recovery_shares()).unwrap(), 0);
    assert_eq!(t.shares.count(), 1);
    block_on(t.other().rotate_epoch()).unwrap();
    assert_eq!(block_on(t.other().reconcile_recovery_shares()).unwrap(), 1);
    assert_eq!(t.shares.count(), 0);
    assert!(t.journal.staged_recovery_shares().unwrap().is_empty());
}

#[test]
fn a_code_setup_that_dies_after_commit_keeps_its_share() {
    let mut t = two_handles();
    // The second share read is the check made after the bundle is committed.
    t.hook(2, Interrupt::Die);
    assert!(
        t.phone
            .create_recovery_code(Mechanism::Code)
            .now_or_never()
            .is_none()
    );

    assert_eq!(block_on(t.other().reconcile_recovery_shares()).unwrap(), 0);
    block_on(t.other().rotate_epoch()).unwrap();
    assert_eq!(block_on(t.other().reconcile_recovery_shares()).unwrap(), 0);
    assert_eq!(t.shares.count(), 1);
    assert!(t.journal.staged_recovery_shares().unwrap().is_empty());
}

#[test]
fn reconcile_between_a_passkey_share_upload_and_its_commit_keeps_the_share() {
    let mut t = two_handles();
    t.interrupt_with_reconcile(false);

    let setup = block_on(t.phone.create_passkey_recovery(&[41; 32], b"interleaved")).unwrap();

    assert!(t.shares.has_share(&setup.vdevice_id));
}

#[test]
fn a_passkey_setup_that_dies_before_commit_is_cleared_after_the_next_epoch() {
    let mut t = two_handles();
    t.hook(1, Interrupt::Die);
    assert!(
        t.phone
            .create_passkey_recovery(&[43; 32], b"before-commit")
            .now_or_never()
            .is_none()
    );
    assert_eq!(t.shares.count(), 1);

    assert_eq!(block_on(t.other().reconcile_recovery_shares()).unwrap(), 0);
    assert_eq!(t.shares.count(), 1);
    block_on(t.other().rotate_epoch()).unwrap();
    assert_eq!(block_on(t.other().reconcile_recovery_shares()).unwrap(), 1);
    assert_eq!(t.shares.count(), 0);
}

/// A directory publisher that never answers, so the process stops after the
/// mailbox epoch commit.
struct HangingPublisher;

#[async_trait::async_trait]
impl KeyPublisher for HangingPublisher {
    async fn publish(&self, _rec: &MailboxKeysRecord) -> labyrinth::Result<()> {
        futures::future::pending().await
    }
}

#[test]
fn a_passkey_setup_that_dies_after_commit_keeps_its_share() {
    let mut t = two_handles();
    let saved = t.phone.export_state().unwrap();
    let mut dying = block_on(Labyrinth::from_state(
        &saved,
        A,
        Box::new(signer(1)),
        backends_with(
            &t.net,
            &t.clock,
            A,
            Box::new(t.net.mailbox(A)),
            vec![Box::new(HangingPublisher)],
        ),
    ))
    .unwrap();
    dying.set_state_sink(Box::new(t.journal.clone()));
    dying.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(t.shares.clone()))));
    assert!(
        dying
            .create_passkey_recovery(&[47; 32], b"after-commit")
            .now_or_never()
            .is_none()
    );

    assert_eq!(block_on(t.other().reconcile_recovery_shares()).unwrap(), 0);
    assert_eq!(t.shares.count(), 1);
    assert!(t.journal.staged_recovery_shares().unwrap().is_empty());
}

#[test]
fn a_failed_read_after_commit_preserves_the_method_and_keeps_both_handles_usable() {
    let mut t = two_handles();
    let other_slot = Arc::new(Mutex::new(None));
    let other = t.other.take().unwrap();
    // Handle A publishes the method, handle B syncs it, then A's second read fails.
    t.hook(2, Interrupt::SyncThenFail(other, other_slot.clone()));

    let err = block_on(t.phone.create_recovery_code(Mechanism::Code)).unwrap_err();
    assert!(matches!(err, Error::Backend(_)));

    // Published method and share must be preserved (1 share remains, not 0).
    assert_eq!(t.shares.count(), 1);
    let published = block_on(t.net.mailbox(A).list_virtual_devices()).unwrap();
    assert_eq!(published.len(), 1);

    // Handle B's next sync must succeed (no `MemberTampered`).
    let mut other = other_slot.lock().unwrap().take().unwrap();
    block_on(other.sync_epochs()).unwrap();
    assert_eq!(other.latest_epoch(), t.phone.latest_epoch());

    // Reconciliation recognizes the live method, keeps the share, and clears the journal.
    assert_eq!(block_on(other.reconcile_recovery_shares()).unwrap(), 0);
    assert_eq!(t.shares.count(), 1);
    assert!(t.journal.staged_recovery_shares().unwrap().is_empty());

    // Both handles remain usable for subsequent rotations and code creation.
    let epoch = t.phone.latest_epoch();
    block_on(t.phone.sync_epochs()).unwrap();
    block_on(t.phone.rotate_epoch()).unwrap();
    assert_eq!(t.phone.latest_epoch(), epoch + 1);
    let setup = block_on(t.phone.create_recovery_code(Mechanism::Code)).unwrap();
    assert!(t.restores(setup.code.as_str()));

    // Tamper detection remains intact: omitting a synced member still reports `MemberTampered`.
    let saved = other.export_state().unwrap();
    let faulty = Faulty::new(t.net.mailbox(A));
    let mut watcher = block_on(Labyrinth::from_state(
        &saved,
        A,
        Box::new(signer(1)),
        backends_with(&t.net, &t.clock, A, Box::new(faulty.clone()), vec![]),
    ))
    .unwrap();
    block_on(watcher.sync_epochs()).unwrap();
    let vdev_key = published[0]
        .to_bundle_for_did(A)
        .unwrap()
        .0
        .public
        .device_key_pub;
    *faulty.omit.lock().unwrap() = Some(vdev_key);
    assert!(matches!(
        block_on(watcher.sync_epochs()),
        Err(Error::MemberTampered { .. })
    ));
}

#[test]
fn an_interrupted_code_write_with_unknown_outcome_preserves_until_reconciled() {
    // Subcase 1: epoch write committed on the store, reply lost, readback failed (unknown outcome).
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, false);
    let journal = Journal::default();
    let faulty = Faulty::new(net.mailbox(A));
    net.register_chat_device(A, tpub(1));
    let mut phone = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends_with(&net, &clock, A, Box::new(faulty.clone()), vec![]),
    ))
    .unwrap();
    block_on(phone.rotate_epoch()).unwrap();
    let saved = phone.export_state().unwrap();
    let mut other = block_on(Labyrinth::from_state(
        &saved,
        A,
        Box::new(signer(1)),
        backends(&net, &clock, A),
    ))
    .unwrap();
    phone.set_state_sink(Box::new(journal.clone()));
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    other.set_state_sink(Box::new(journal.clone()));
    other.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));

    faulty.lose_epoch_reply.store(true, Ordering::SeqCst);
    let err = block_on(phone.create_recovery_code(Mechanism::Code)).unwrap_err();
    assert!(matches!(err, Error::Backend(_)));
    assert_eq!(shares.count(), 1);
    assert_eq!(journal.staged_recovery_shares().unwrap().len(), 1);

    // Handle B syncs cleanly (no `MemberTampered`) and reconciliation keeps the committed share.
    block_on(other.sync_epochs()).unwrap();
    assert_eq!(block_on(other.reconcile_recovery_shares()).unwrap(), 0);
    assert_eq!(shares.count(), 1);
    assert!(journal.staged_recovery_shares().unwrap().is_empty());

    // Subcase 2: epoch write did NOT commit, readback also failed (unknown outcome).
    faulty.fail_epoch_unknown.store(true, Ordering::SeqCst);
    let err = block_on(phone.create_recovery_code(Mechanism::Code)).unwrap_err();
    assert!(matches!(err, Error::Backend(_)));
    assert_eq!(shares.count(), 2);
    assert_eq!(journal.staged_recovery_shares().unwrap().len(), 1);

    // Before a newer epoch opens, reconciliation keeps the ambiguous share.
    assert_eq!(block_on(other.reconcile_recovery_shares()).unwrap(), 0);
    assert_eq!(shares.count(), 2);

    // Once handle B opens the next epoch without it, reconciliation confirms cleanup is safe.
    block_on(other.rotate_epoch()).unwrap();
    assert_eq!(block_on(other.reconcile_recovery_shares()).unwrap(), 1);
    assert_eq!(shares.count(), 1);
    assert!(journal.staged_recovery_shares().unwrap().is_empty());

    // Subcase 3: `create_bundle` (non-V3 keychain) with lost bundle reply and failed readback
    // preserves the published bundle and does not break handle B's sync.
    let before_vdevs = block_on(net.mailbox(A).list_virtual_devices())
        .unwrap()
        .len();
    faulty.lose_bundle_reply.store(true, Ordering::SeqCst);
    let err = block_on(phone.create_recovery_code(Mechanism::Keychain)).unwrap_err();
    assert!(matches!(err, Error::Backend(_)));
    let after_vdevs = block_on(net.mailbox(A).list_virtual_devices())
        .unwrap()
        .len();
    assert_eq!(after_vdevs, before_vdevs + 1);
    block_on(other.sync_epochs()).unwrap();
}

#[test]
fn an_in_flight_rotation_never_drops_a_completed_code_setup() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, false);
    let journal = Journal::default();
    let mut handle_a = init(&net, &clock, A, 1);
    block_on(handle_a.rotate_epoch()).unwrap();
    let saved = handle_a.export_state().unwrap();

    // Handle B shares the device state, journal, and share store, with a faulty
    // mailbox that runs handle A's code setup while B's rotation write is in flight.
    let faulty = Faulty::new(net.mailbox(A));
    let mut handle_b = block_on(Labyrinth::from_state(
        &saved,
        A,
        Box::new(signer(1)),
        backends_with(&net, &clock, A, Box::new(faulty.clone()), vec![]),
    ))
    .unwrap();
    handle_a.set_state_sink(Box::new(journal.clone()));
    handle_a.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    handle_b.set_state_sink(Box::new(journal.clone()));
    handle_b.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));
    *faulty.setup_during_epoch_write.lock().unwrap() = Some(Box::new(handle_a));

    block_on(handle_b.rotate_epoch()).unwrap();

    let code = faulty.code_from_setup.lock().unwrap().clone().unwrap();
    assert_eq!(shares.count(), 1);
    assert!(journal.staged_recovery_shares().unwrap().is_empty());
    net.register_chat_device(A, tpub(9));
    block_on(Labyrinth::restore_with_recovery_code_shared(
        A,
        &code,
        Box::new(signer(9)),
        backends(&net, &clock, A),
        Some(RecoveryShares::read_write(Box::new(shares))),
    ))
    .expect("completed code setup must not be lost to an in-flight rotation");
}

/// Sequential `MailboxStore` wrapper that inherits the default non-atomic
/// `MailboxStore::create_recovery_bundle` implementation and can drop the reply
/// of `create_epoch_member` after committing it.
#[derive(Clone)]
struct SequentialMailbox {
    inner: Arc<labyrinth::store::memory::MemoryMailbox>,
    lose_member_reply: Arc<AtomicBool>,
    fail_member_precommit: Arc<AtomicBool>,
}

impl SequentialMailbox {
    fn new(inner: labyrinth::store::memory::MemoryMailbox) -> Self {
        Self {
            inner: Arc::new(inner),
            lose_member_reply: Arc::new(AtomicBool::new(false)),
            fail_member_precommit: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[async_trait::async_trait]
impl MailboxStore for SequentialMailbox {
    fn owner(&self) -> &str {
        self.inner.owner()
    }
    async fn create_device(&self, d: &labyrinth::records::Device) -> labyrinth::Result<()> {
        self.inner.create_device(d).await
    }
    async fn set_device_revoked(
        &self,
        k: &labyrinth::sign::XVerifyingKey,
        at: &str,
    ) -> labyrinth::Result<()> {
        self.inner.set_device_revoked(k, at).await
    }
    async fn set_device_revocation(
        &self,
        k: &labyrinth::sign::XVerifyingKey,
        at: &str,
        rev: &labyrinth::records::DeviceRevocationDef,
    ) -> labyrinth::Result<()> {
        self.inner.set_device_revocation(k, at, rev).await
    }
    async fn get_device(
        &self,
        k: &labyrinth::sign::XVerifyingKey,
    ) -> labyrinth::Result<Option<labyrinth::records::Device>> {
        self.inner.get_device(k).await
    }
    async fn list_devices(&self) -> labyrinth::Result<Vec<labyrinth::records::Device>> {
        self.inner.list_devices().await
    }
    async fn create_epoch(
        &self,
        e: &labyrinth::records::Epoch,
        m: &[labyrinth::records::EpochMember],
    ) -> labyrinth::Result<String> {
        self.inner.create_epoch(e, m).await
    }
    async fn atomic_enroll(
        &self,
        bundle: &labyrinth::store::AtomicEnrollBundle,
    ) -> labyrinth::Result<String> {
        self.inner.atomic_enroll(bundle).await
    }
    async fn get_epoch(
        &self,
        s: u64,
    ) -> labyrinth::Result<Option<labyrinth::store::Stored<labyrinth::records::Epoch>>> {
        self.inner.get_epoch(s).await
    }
    async fn list_epochs(
        &self,
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::Epoch>>> {
        self.inner.list_epochs().await
    }
    async fn create_epoch_member(
        &self,
        m: &labyrinth::records::EpochMember,
    ) -> labyrinth::Result<()> {
        if self.fail_member_precommit.swap(false, Ordering::SeqCst) {
            return Err(Error::NotFound("epoch"));
        }
        self.inner.create_epoch_member(m).await?;
        if self.lose_member_reply.swap(false, Ordering::SeqCst) {
            return Err(Error::Backend(
                "lost member reply on sequential store".into(),
            ));
        }
        Ok(())
    }
    async fn list_epoch_members(
        &self,
        s: u64,
    ) -> labyrinth::Result<Vec<labyrinth::records::EpochMember>> {
        self.inner.list_epoch_members(s).await
    }
    async fn create_virtual_device(
        &self,
        v: &labyrinth::records::VirtualDevice,
    ) -> labyrinth::Result<()> {
        self.inner.create_virtual_device(v).await
    }
    // Deliberately inherit default sequential `create_recovery_bundle`!
    async fn get_virtual_device(
        &self,
        id: &[u8; 16],
    ) -> labyrinth::Result<Option<labyrinth::records::VirtualDevice>> {
        self.inner.get_virtual_device(id).await
    }
    async fn list_virtual_devices(
        &self,
    ) -> labyrinth::Result<Vec<labyrinth::records::VirtualDevice>> {
        self.inner.list_virtual_devices().await
    }
    async fn touch_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
        self.inner.touch_virtual_device(id).await
    }
    async fn delete_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
        self.inner.delete_virtual_device(id).await
    }
    async fn append_owner_batch(
        &self,
        b: &labyrinth::records::OwnerBatch,
    ) -> labyrinth::Result<String> {
        self.inner.append_owner_batch(b).await
    }
    async fn list_owner_batches(
        &self,
        t: &str,
        r: TimeRange,
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::OwnerBatch>>> {
        self.inner.list_owner_batches(t, r).await
    }
    async fn publish_mailbox_keys(&self, r: &MailboxKeysRecord) -> labyrinth::Result<()> {
        self.inner.publish_mailbox_keys(r).await
    }
    async fn delete_squatted_epoch(&self, seq: u64) -> labyrinth::Result<()> {
        self.inner.delete_squatted_epoch(seq).await
    }
    async fn get_read_state(
        &self,
        conversation_id: &str,
    ) -> labyrinth::Result<Option<(labyrinth::records::ReadStateRecord, Option<String>)>> {
        self.inner.get_read_state(conversation_id).await
    }
    async fn put_read_state(
        &self,
        conversation_id: &str,
        record: &labyrinth::records::ReadStateRecord,
        expected_cid: Option<&str>,
    ) -> labyrinth::Result<String> {
        self.inner
            .put_read_state(conversation_id, record, expected_cid)
            .await
    }
    async fn list_read_states(
        &self,
    ) -> labyrinth::Result<Vec<(String, labyrinth::records::ReadStateRecord, Option<String>)>> {
        self.inner.list_read_states().await
    }
    async fn get_circle_owner_state(
        &self,
        circle_id: &str,
    ) -> labyrinth::Result<Option<(labyrinth::records::CircleOwnerStateRecord, Option<String>)>>
    {
        self.inner.get_circle_owner_state(circle_id).await
    }
    async fn put_circle_owner_state(
        &self,
        circle_id: &str,
        record: &labyrinth::records::CircleOwnerStateRecord,
        expected_cid: Option<&str>,
    ) -> labyrinth::Result<String> {
        self.inner
            .put_circle_owner_state(circle_id, record, expected_cid)
            .await
    }
    async fn list_circle_owner_states(
        &self,
    ) -> labyrinth::Result<
        Vec<(
            String,
            labyrinth::records::CircleOwnerStateRecord,
            Option<String>,
        )>,
    > {
        self.inner.list_circle_owner_states().await
    }
}

#[test]
fn sequential_bundle_write_unknown_member_outcome_preserves_bundle_and_keeps_handles_usable() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let seq_mb = SequentialMailbox::new(net.mailbox(A));
    net.register_chat_device(A, tpub(1));
    let mut phone = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends_with(&net, &clock, A, Box::new(seq_mb.clone()), vec![]),
    ))
    .unwrap();
    let saved = phone.export_state().unwrap();
    let mut other = block_on(Labyrinth::from_state(
        &saved,
        A,
        Box::new(signer(1)),
        backends(&net, &clock, A),
    ))
    .unwrap();

    // Definite pre-publication failure on a sequential backend cleans up the bundle.
    seq_mb.fail_member_precommit.store(true, Ordering::SeqCst);
    let err = block_on(phone.create_recovery_code(Mechanism::Keychain)).unwrap_err();
    assert!(matches!(err, Error::NotFound("epoch")));
    assert_eq!(
        block_on(net.mailbox(A).list_virtual_devices())
            .unwrap()
            .len(),
        0
    );

    // Unknown outcome after `create_epoch_member` committed on a sequential backend must
    // preserve the bundle (no rollback that leaves member without bundle -> `MemberTampered`).
    seq_mb.lose_member_reply.store(true, Ordering::SeqCst);
    let err = block_on(phone.create_recovery_code(Mechanism::Keychain)).unwrap_err();
    assert!(matches!(err, Error::Backend(_)));
    assert_eq!(
        block_on(net.mailbox(A).list_virtual_devices())
            .unwrap()
            .len(),
        1
    );
    block_on(other.sync_epochs()).unwrap();
    block_on(other.rotate_epoch()).unwrap();
    block_on(phone.sync_epochs()).unwrap();
    assert_eq!(phone.latest_epoch(), other.latest_epoch());
}

/// Mailbox wrapper that invokes a one-shot callback right before `create_epoch`
/// so a concurrent sibling revocation commits epoch `E+1` first, forcing a conflict.
struct PendingConcurrentRevoke {
    net: MemoryBackend,
    clock: TestClock,
    revoker: Labyrinth,
    target_key: labyrinth::sign::XVerifyingKey,
    target_transport_seed: u8,
}

struct ConflictRevokeMailbox {
    inner: labyrinth::store::memory::MemoryMailbox,
    before_create_epoch: Arc<Mutex<Option<PendingConcurrentRevoke>>>,
}

#[async_trait::async_trait]
impl MailboxStore for ConflictRevokeMailbox {
    fn owner(&self) -> &str {
        self.inner.owner()
    }
    async fn create_device(&self, d: &labyrinth::records::Device) -> labyrinth::Result<()> {
        self.inner.create_device(d).await
    }
    async fn set_device_revoked(
        &self,
        k: &labyrinth::sign::XVerifyingKey,
        at: &str,
    ) -> labyrinth::Result<()> {
        self.inner.set_device_revoked(k, at).await
    }
    async fn set_device_revocation(
        &self,
        k: &labyrinth::sign::XVerifyingKey,
        at: &str,
        rev: &labyrinth::records::DeviceRevocationDef,
    ) -> labyrinth::Result<()> {
        self.inner.set_device_revocation(k, at, rev).await
    }
    async fn get_device(
        &self,
        k: &labyrinth::sign::XVerifyingKey,
    ) -> labyrinth::Result<Option<labyrinth::records::Device>> {
        self.inner.get_device(k).await
    }
    async fn list_devices(&self) -> labyrinth::Result<Vec<labyrinth::records::Device>> {
        self.inner.list_devices().await
    }
    async fn create_epoch(
        &self,
        e: &labyrinth::records::Epoch,
        m: &[labyrinth::records::EpochMember],
    ) -> labyrinth::Result<String> {
        let pending = self.before_create_epoch.lock().unwrap().take();
        if let Some(mut action) = pending {
            action.net.remove_chat_device(
                A,
                tpub(action.target_transport_seed),
                action.clock.now_ms() + 1,
            );
            action.clock.advance(5);
            action.revoker.revoke_device(&action.target_key).await?;
        }
        self.inner.create_epoch(e, m).await
    }
    async fn atomic_enroll(
        &self,
        bundle: &labyrinth::store::AtomicEnrollBundle,
    ) -> labyrinth::Result<String> {
        self.inner.atomic_enroll(bundle).await
    }
    async fn get_epoch(
        &self,
        s: u64,
    ) -> labyrinth::Result<Option<labyrinth::store::Stored<labyrinth::records::Epoch>>> {
        self.inner.get_epoch(s).await
    }
    async fn list_epochs(
        &self,
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::Epoch>>> {
        self.inner.list_epochs().await
    }
    async fn create_epoch_member(
        &self,
        m: &labyrinth::records::EpochMember,
    ) -> labyrinth::Result<()> {
        self.inner.create_epoch_member(m).await
    }
    async fn list_epoch_members(
        &self,
        s: u64,
    ) -> labyrinth::Result<Vec<labyrinth::records::EpochMember>> {
        self.inner.list_epoch_members(s).await
    }
    async fn create_virtual_device(
        &self,
        v: &labyrinth::records::VirtualDevice,
    ) -> labyrinth::Result<()> {
        self.inner.create_virtual_device(v).await
    }
    async fn get_virtual_device(
        &self,
        id: &[u8; 16],
    ) -> labyrinth::Result<Option<labyrinth::records::VirtualDevice>> {
        self.inner.get_virtual_device(id).await
    }
    async fn list_virtual_devices(
        &self,
    ) -> labyrinth::Result<Vec<labyrinth::records::VirtualDevice>> {
        self.inner.list_virtual_devices().await
    }
    async fn touch_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
        self.inner.touch_virtual_device(id).await
    }
    async fn delete_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
        self.inner.delete_virtual_device(id).await
    }
    async fn append_owner_batch(
        &self,
        b: &labyrinth::records::OwnerBatch,
    ) -> labyrinth::Result<String> {
        self.inner.append_owner_batch(b).await
    }
    async fn list_owner_batches(
        &self,
        t: &str,
        r: TimeRange,
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::OwnerBatch>>> {
        self.inner.list_owner_batches(t, r).await
    }
    async fn publish_mailbox_keys(&self, r: &MailboxKeysRecord) -> labyrinth::Result<()> {
        self.inner.publish_mailbox_keys(r).await
    }
    async fn delete_squatted_epoch(&self, seq: u64) -> labyrinth::Result<()> {
        self.inner.delete_squatted_epoch(seq).await
    }
    async fn get_read_state(
        &self,
        conversation_id: &str,
    ) -> labyrinth::Result<Option<(labyrinth::records::ReadStateRecord, Option<String>)>> {
        self.inner.get_read_state(conversation_id).await
    }
    async fn put_read_state(
        &self,
        conversation_id: &str,
        record: &labyrinth::records::ReadStateRecord,
        expected_cid: Option<&str>,
    ) -> labyrinth::Result<String> {
        self.inner
            .put_read_state(conversation_id, record, expected_cid)
            .await
    }
    async fn list_read_states(
        &self,
    ) -> labyrinth::Result<Vec<(String, labyrinth::records::ReadStateRecord, Option<String>)>> {
        self.inner.list_read_states().await
    }
    async fn get_circle_owner_state(
        &self,
        circle_id: &str,
    ) -> labyrinth::Result<Option<(labyrinth::records::CircleOwnerStateRecord, Option<String>)>>
    {
        self.inner.get_circle_owner_state(circle_id).await
    }
    async fn put_circle_owner_state(
        &self,
        circle_id: &str,
        record: &labyrinth::records::CircleOwnerStateRecord,
        expected_cid: Option<&str>,
    ) -> labyrinth::Result<String> {
        self.inner
            .put_circle_owner_state(circle_id, record, expected_cid)
            .await
    }
    async fn list_circle_owner_states(
        &self,
    ) -> labyrinth::Result<
        Vec<(
            String,
            labyrinth::records::CircleOwnerStateRecord,
            Option<String>,
        )>,
    > {
        self.inner.list_circle_owner_states().await
    }
}

#[test]
fn code_setup_conflict_honors_concurrent_sibling_and_self_revocation() {
    // Part 1: Concurrent revocation of a third device C wins epoch E+1. Handle A's
    // code setup conflicts, re-reads E+1, honors C's revocation in E+2 (never re-adds C),
    // and returns a working recovery code.
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let shares = CappedShareStore::new(A, false);
    let mut phone = init(&net, &clock, A, 1);
    let mut laptop = sibling(&net, &clock, &mut phone, 2);
    let tablet = sibling(&net, &clock, &mut phone, 3);
    let tablet_key = tablet.device_public().device_key_pub;
    block_on(phone.sync_epochs()).unwrap();
    block_on(laptop.sync_epochs()).unwrap();
    let saved_phone = phone.export_state().unwrap();

    let hook_slot = Arc::new(Mutex::new(Some(PendingConcurrentRevoke {
        net: net.clone(),
        clock: clock.clone(),
        revoker: laptop,
        target_key: tablet_key,
        target_transport_seed: 3,
    })));
    let conflict_mb = ConflictRevokeMailbox {
        inner: net.mailbox(A),
        before_create_epoch: hook_slot,
    };
    let mut phone_racer = block_on(Labyrinth::from_state(
        &saved_phone,
        A,
        Box::new(signer(1)),
        backends_with(&net, &clock, A, Box::new(conflict_mb), vec![]),
    ))
    .unwrap();
    phone_racer.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares.clone()))));

    let before_epoch = phone_racer.latest_epoch();
    let setup = block_on(phone_racer.create_recovery_code(Mechanism::Code)).unwrap();
    assert_eq!(phone_racer.latest_epoch(), before_epoch + 2);
    assert_eq!(shares.count(), 1);
    let members = block_on(
        net.mailbox(A)
            .list_epoch_members(phone_racer.latest_epoch()),
    )
    .unwrap();
    assert!(
        !members
            .iter()
            .any(|m| m.device_key_pubkey.0.as_slice() == tablet_key.0.as_slice()),
        "concurrently revoked device must never be re-added after code-setup conflict retry"
    );
    net.register_chat_device(A, tpub(9));
    block_on(Labyrinth::restore_with_recovery_code_shared(
        A,
        setup.code.as_str(),
        Box::new(signer(9)),
        backends(&net, &clock, A),
        Some(RecoveryShares::read_write(Box::new(shares.clone()))),
    ))
    .expect("recovered code after conflict retry must restore cleanly");

    // Part 2: Concurrent revocation of handle A itself wins E+1. Handle A's code setup
    // conflicts, re-reads E+1, honors its own revocation, fails without releasing a code,
    // and leaves its uncommitted share rolled back.
    let net2 = MemoryBackend::new();
    let clock2 = TestClock::default();
    let shares2 = CappedShareStore::new(A, false);
    let mut phone2 = init(&net2, &clock2, A, 1);
    let mut laptop2 = sibling(&net2, &clock2, &mut phone2, 2);
    let phone2_key = phone2.device_public().device_key_pub;
    block_on(phone2.sync_epochs()).unwrap();
    block_on(laptop2.sync_epochs()).unwrap();
    let saved_phone2 = phone2.export_state().unwrap();

    let hook_slot2 = Arc::new(Mutex::new(Some(PendingConcurrentRevoke {
        net: net2.clone(),
        clock: clock2.clone(),
        revoker: laptop2,
        target_key: phone2_key,
        target_transport_seed: 1,
    })));
    let conflict_mb2 = ConflictRevokeMailbox {
        inner: net2.mailbox(A),
        before_create_epoch: hook_slot2,
    };
    let mut phone2_racer = block_on(Labyrinth::from_state(
        &saved_phone2,
        A,
        Box::new(signer(1)),
        backends_with(&net2, &clock2, A, Box::new(conflict_mb2), vec![]),
    ))
    .unwrap();
    phone2_racer.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(shares2.clone()))));

    let err = block_on(phone2_racer.create_recovery_code(Mechanism::Code)).unwrap_err();
    assert!(
        matches!(err, Error::NotEpochMember | Error::Unattested),
        "expected self-revocation refusal after conflict, got {err:?}"
    );
    assert_eq!(shares2.count(), 0);
}

#[test]
fn passkey_failed_post_commit_share_read_preserves_method_and_keeps_handles_usable() {
    let mut t = two_handles();
    let other_slot = Arc::new(Mutex::new(None));
    let other = t.other.take().unwrap();
    // Pre-commit share check is read #1; post-commit share check is read #2.
    t.hook(2, Interrupt::SyncThenFail(other, other_slot.clone()));

    let err = block_on(
        t.phone
            .create_passkey_recovery(&[61; 32], b"pk-post-commit"),
    )
    .unwrap_err();
    assert!(matches!(err, Error::Backend(_)));

    assert_eq!(t.shares.count(), 1);
    assert_eq!(
        block_on(t.net.mailbox(A).list_virtual_devices())
            .unwrap()
            .len(),
        1
    );
    let mut other = other_slot.lock().unwrap().take().unwrap();
    block_on(other.sync_epochs()).unwrap();
    assert_eq!(other.latest_epoch(), t.phone.latest_epoch());
    assert_eq!(block_on(other.reconcile_recovery_shares()).unwrap(), 0);
    assert_eq!(t.shares.count(), 1);
    assert!(t.journal.staged_recovery_shares().unwrap().is_empty());
}

#[test]
fn multi_share_rotation_preflight_quota_prevents_partial_staging_and_rollback_tombstones() {
    use labyrinth::recovery_share::ShareQuota;
    use std::sync::atomic::AtomicUsize;

    #[derive(Clone)]
    struct QuotaTrackingStore {
        inner: MemoryShares,
        quota: Arc<Mutex<ShareQuota>>,
        put_calls: Arc<AtomicUsize>,
        delete_calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ShareStore for QuotaTrackingStore {
        async fn put_share(
            &self,
            vdevice_id: &[u8; 16],
            share: &RecoveryShare,
            fetch_verifier: &[u8; 32],
            mechanism: Mechanism,
        ) -> labyrinth::Result<()> {
            self.put_calls.fetch_add(1, Ordering::SeqCst);
            self.inner
                .put_share(vdevice_id, share, fetch_verifier, mechanism)
                .await
        }

        async fn get_share(
            &self,
            vdevice_id: &[u8; 16],
            fetch_token: &[u8; 32],
        ) -> labyrinth::Result<Option<RecoveryShare>> {
            self.inner.get_share(vdevice_id, fetch_token).await
        }

        async fn delete_share(&self, vdevice_id: &[u8; 16]) -> labyrinth::Result<()> {
            self.delete_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.delete_share(vdevice_id).await
        }

        async fn share_quota(&self) -> labyrinth::Result<Option<ShareQuota>> {
            Ok(Some(*self.quota.lock().unwrap()))
        }
    }

    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let quota = Arc::new(Mutex::new(ShareQuota {
        remaining_live_shares: 10,
        remaining_tombstones: 10,
    }));
    let put_calls = Arc::new(AtomicUsize::new(0));
    let delete_calls = Arc::new(AtomicUsize::new(0));
    let store = QuotaTrackingStore {
        inner: MemoryShares::new(A),
        quota: quota.clone(),
        put_calls: put_calls.clone(),
        delete_calls: delete_calls.clone(),
    };

    let mut phone = init(&net, &clock, A, 1);
    phone.set_recovery_shares(Some(RecoveryShares::read_write(Box::new(store.clone()))));
    let laptop = sibling(&net, &clock, &mut phone, 2);
    let laptop_key = laptop.device_public().device_key_pub;
    block_on(phone.sync_epochs()).unwrap();

    // Create two V3 recovery codes so revoking `laptop` must stage 2 replacement shares.
    let _code1 = block_on(phone.create_recovery_code(Mechanism::Code)).unwrap();
    let _code2 = block_on(phone.create_recovery_code(Mechanism::Code)).unwrap();
    assert_eq!(put_calls.load(Ordering::SeqCst), 2);
    assert_eq!(delete_calls.load(Ordering::SeqCst), 0);

    // Simulate only 1 remaining tombstone slot (need 2 to stage both replacements).
    *quota.lock().unwrap() = ShareQuota {
        remaining_live_shares: 10,
        remaining_tombstones: 1,
    };
    let err = block_on(phone.revoke_device(&laptop_key)).unwrap_err();
    assert_eq!(err, Error::RecoveryTombstoneLimitReached);
    // Neither put_share nor delete_share (rollback) was called!
    assert_eq!(put_calls.load(Ordering::SeqCst), 2);
    assert_eq!(delete_calls.load(Ordering::SeqCst), 0);

    // Simulate only 1 remaining live-share slot (need 2 to stage both replacements).
    *quota.lock().unwrap() = ShareQuota {
        remaining_live_shares: 1,
        remaining_tombstones: 10,
    };
    let err = block_on(phone.revoke_device(&laptop_key)).unwrap_err();
    assert_eq!(err, Error::RecoveryShareLimitReached);
    assert_eq!(put_calls.load(Ordering::SeqCst), 2);
    assert_eq!(delete_calls.load(Ordering::SeqCst), 0);

    // Once sufficient headroom is available (2 slots), revocation succeeds cleanly.
    *quota.lock().unwrap() = ShareQuota {
        remaining_live_shares: 2,
        remaining_tombstones: 2,
    };
    block_on(phone.revoke_device(&laptop_key)).unwrap();
    assert_eq!(put_calls.load(Ordering::SeqCst), 4);
    assert_eq!(delete_calls.load(Ordering::SeqCst), 2);
}
