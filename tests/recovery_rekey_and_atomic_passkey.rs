//! Integration tests verifying:
//! 1. Per-mechanism recovery re-keying (`Mechanism::Passkey`, `Mechanism::Keychain`,
//!    `Mechanism::Code`) during physical device revocation and Hard Shred compaction cuts,
//!    including loud failure when passkey re-key material / downgrade approval is missing.
//! 2. `Error::EpochUnanchored` carrying `Box<RotationReport>` directly on directory
//!    publication failures for both `revoke_device*` and `hard_shred_compaction_cut*`.
//! 3. Atomic `create_passkey_recovery_with_rp_id` staging and rollback on epoch commit
//!    failure, including 40 repeated failed attempts + 1 valid attempt against a 32-share
//!    custodian cap (`MAX_SHARES_PER_DID`).
//! 4. `Labyrinth::reconcile_recovery_shares` cleaning up locally tracked and unreferenced
//!    virtual device shares/bundles after interrupted setups.

#[path = "support/net.rs"]
mod net;
#[path = "support/shares.rs"]
mod shares;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::client::{
    Clock as _, Labyrinth, PasskeyRekeyMaterial, RecoveryRekeyAction, RecoveryRekeyPlan,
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
fn reconcile_recovery_shares_cleans_tracked_and_unreferenced_shares() {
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

    // Simulate two orphaned shares left behind by an interrupted setup:
    // 1. A locally tracked staged share ID (e.g. rollback failed during outage).
    let tracked_orphan = [0xAAu8; 16];
    let share_a = RecoveryShare::generate().unwrap();
    block_on(shares.put_share(&tracked_orphan, &share_a, &[1u8; 32], Mechanism::Passkey)).unwrap();
    phone.track_staged_recovery_share(tracked_orphan);

    // 2. An unreferenced share on the custodian that isn't even locally tracked.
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

    // Reconcile: both orphans are deleted, active passkey share stays intact.
    let removed = block_on(phone.reconcile_recovery_shares()).unwrap();
    assert_eq!(removed, 2);
    assert_eq!(shares.count(), 1);
    assert!(shares.has_share(&active_pk.vdevice_id));
    assert!(!shares.has_share(&tracked_orphan));
    assert!(!shares.has_share(&unreferenced_orphan));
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
