//! Review 2: account deletion never strands the user. A failed remote
//! `deleteAccountData` still clears the client and reports the error; the
//! remote half is retried later without any client state.

#[path = "support/shares.rs"]
mod shares;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::client::{
    Backends, Labyrinth, SystemClock, delete_account_remote, delete_account_remote_with_shares,
    retry_delete_v3_shares,
};
use labyrinth::records::{
    Device, Epoch, EpochMember, MailboxKeysRecord, OwnerBatch, VirtualDevice,
};
use labyrinth::recovery_share::RecoveryShares;
use labyrinth::sign::{Ed25519Transport, XVerifyingKey};
use labyrinth::store::memory::{MemoryBackend, MemoryMailbox};
use labyrinth::store::{
    AtomicEnrollBundle, KeyPublisher, MailboxDirectory as _, MailboxStore, Stored, TimeRange,
};
use labyrinth::virtual_device::Mechanism;
use shares::MemoryShares;

const A: &str = "did:plc:alice";
const B: &str = "did:plc:bob";

fn signer(seed: u8) -> Ed25519Transport {
    Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
}

/// Fails `delete_account` while `down` is set.
#[derive(Clone)]
struct FlakyMailbox {
    inner: Arc<MemoryMailbox>,
    down: Arc<AtomicBool>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MailboxStore for FlakyMailbox {
    fn owner(&self) -> &str {
        self.inner.owner()
    }
    async fn create_device(&self, d: &Device) -> labyrinth::Result<()> {
        self.inner.create_device(d).await
    }
    async fn set_device_revoked(&self, k: &XVerifyingKey, at: &str) -> labyrinth::Result<()> {
        self.inner.set_device_revoked(k, at).await
    }
    async fn set_device_revocation(
        &self,
        k: &XVerifyingKey,
        at: &str,
        rev: &labyrinth::records::DeviceRevocationDef,
    ) -> labyrinth::Result<()> {
        self.inner.set_device_revocation(k, at, rev).await
    }
    async fn get_device(&self, k: &XVerifyingKey) -> labyrinth::Result<Option<Device>> {
        self.inner.get_device(k).await
    }
    async fn list_devices(&self) -> labyrinth::Result<Vec<Device>> {
        self.inner.list_devices().await
    }
    async fn create_epoch(&self, e: &Epoch, m: &[EpochMember]) -> labyrinth::Result<String> {
        self.inner.create_epoch(e, m).await
    }
    async fn atomic_enroll(&self, bundle: &AtomicEnrollBundle) -> labyrinth::Result<String> {
        self.inner.atomic_enroll(bundle).await
    }
    async fn get_epoch(&self, s: u64) -> labyrinth::Result<Option<Stored<Epoch>>> {
        self.inner.get_epoch(s).await
    }
    async fn list_epochs(&self) -> labyrinth::Result<Vec<Stored<Epoch>>> {
        self.inner.list_epochs().await
    }
    async fn create_epoch_member(&self, m: &EpochMember) -> labyrinth::Result<()> {
        self.inner.create_epoch_member(m).await
    }
    async fn list_epoch_members(&self, s: u64) -> labyrinth::Result<Vec<EpochMember>> {
        self.inner.list_epoch_members(s).await
    }
    async fn create_virtual_device(&self, v: &VirtualDevice) -> labyrinth::Result<()> {
        self.inner.create_virtual_device(v).await
    }
    async fn get_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<Option<VirtualDevice>> {
        self.inner.get_virtual_device(id).await
    }
    async fn list_virtual_devices(&self) -> labyrinth::Result<Vec<VirtualDevice>> {
        self.inner.list_virtual_devices().await
    }
    async fn list_virtual_device_records(
        &self,
    ) -> labyrinth::Result<Vec<labyrinth::Result<VirtualDevice>>> {
        self.inner.list_virtual_device_records().await
    }
    async fn touch_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
        self.inner.touch_virtual_device(id).await
    }
    async fn delete_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
        self.inner.delete_virtual_device(id).await
    }
    async fn append_owner_batch(&self, b: &OwnerBatch) -> labyrinth::Result<String> {
        self.inner.append_owner_batch(b).await
    }
    async fn list_owner_batches(
        &self,
        t: &str,
        r: TimeRange,
    ) -> labyrinth::Result<Vec<Stored<OwnerBatch>>> {
        self.inner.list_owner_batches(t, r).await
    }
    async fn publish_mailbox_keys(&self, r: &MailboxKeysRecord) -> labyrinth::Result<()> {
        self.inner.publish_mailbox_keys(r).await
    }
    async fn purge_mailbox(&self) -> labyrinth::Result<()> {
        if self.down.load(Ordering::SeqCst) {
            return Err(Error::Backend("connection reset".into()));
        }
        self.inner.purge_mailbox().await
    }
    async fn delete_account_data(&self) -> labyrinth::Result<()> {
        if self.down.load(Ordering::SeqCst) {
            return Err(Error::Backend("connection reset".into()));
        }
        self.inner.delete_account_data().await
    }
}

fn backends(net: &MemoryBackend, mailbox: Box<dyn MailboxStore>, did: &str) -> Backends {
    Backends {
        mailbox,
        threads: Box::new(net.threads(did)),
        directory: Box::new(net.directory()),
        publishers: vec![],
        clock: Box::new(SystemClock),
    }
}

#[test]
fn remote_failure_still_purges_locally_and_the_retry_finishes_the_job() {
    let net = MemoryBackend::new();
    let down = Arc::new(AtomicBool::new(true));
    let key = signer(1).0.verifying_key().to_bytes();
    net.register_chat_device(A, key);
    let flaky = FlakyMailbox {
        inner: Arc::new(net.mailbox(A)),
        down: down.clone(),
    };
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends(&net, Box::new(flaky.clone()), A),
    ))
    .unwrap();
    // Initial publish happened while down=true? Wait: `publish_mailbox_keys` does not check `down`, so A's keys ARE published!
    net.register_chat_device(B, signer(2).0.verifying_key().to_bytes());
    let _bob = block_on(Labyrinth::initialize(
        B,
        Box::new(signer(2)),
        backends(&net, Box::new(net.mailbox(B)), B),
    ))
    .unwrap();
    block_on(alice.resolve_roster(&[A, B])).unwrap();
    assert!(alice.peer_pin(B).is_some());

    let report = block_on(alice.purge_account()).unwrap();
    let pending = report.remote_pending.expect("remote failure is reported");
    assert!(matches!(pending, Error::Backend(_)));
    assert!(!report.server_side);
    // Local state is cleared regardless.
    assert!(alice.peer_pin(B).is_none());
    // The server still holds the mailbox.
    let dir = net.directory();
    assert!(block_on(dir.latest(A)).unwrap().is_some());

    // Still down: the retry fails, and says so.
    assert!(block_on(delete_account_remote(&flaky, &[])).is_err());
    // Back up: the retry (no client state needed) deletes the account.
    down.store(false, Ordering::SeqCst);
    block_on(delete_account_remote(&flaky, &[])).unwrap();
    assert!(block_on(dir.latest(A)).unwrap().is_none());
    assert!(block_on(flaky.list_devices()).unwrap().is_empty());
    // Idempotent.
    block_on(delete_account_remote(&flaky, &[])).unwrap();
}

/// Mailbox wrapper whose `delete_account_data` returns `Error::NotSupported`,
/// exercising the client-side fallback purge path. Optionally fails
/// `purge_mailbox` while `down` is set.
#[derive(Clone)]
struct FallbackMailbox {
    inner: Arc<MemoryMailbox>,
    down: Arc<AtomicBool>,
}

impl FallbackMailbox {
    fn new(inner: MemoryMailbox) -> Self {
        Self {
            inner: Arc::new(inner),
            down: Arc::new(AtomicBool::new(false)),
        }
    }

    fn with_down(inner: MemoryMailbox, down: Arc<AtomicBool>) -> Self {
        Self {
            inner: Arc::new(inner),
            down,
        }
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MailboxStore for FallbackMailbox {
    fn owner(&self) -> &str {
        self.inner.owner()
    }
    async fn create_device(&self, d: &Device) -> labyrinth::Result<()> {
        self.inner.create_device(d).await
    }
    async fn set_device_revoked(&self, k: &XVerifyingKey, at: &str) -> labyrinth::Result<()> {
        self.inner.set_device_revoked(k, at).await
    }
    async fn set_device_revocation(
        &self,
        k: &XVerifyingKey,
        at: &str,
        rev: &labyrinth::records::DeviceRevocationDef,
    ) -> labyrinth::Result<()> {
        self.inner.set_device_revocation(k, at, rev).await
    }
    async fn get_device(&self, k: &XVerifyingKey) -> labyrinth::Result<Option<Device>> {
        self.inner.get_device(k).await
    }
    async fn list_devices(&self) -> labyrinth::Result<Vec<Device>> {
        self.inner.list_devices().await
    }
    async fn create_epoch(&self, e: &Epoch, m: &[EpochMember]) -> labyrinth::Result<String> {
        self.inner.create_epoch(e, m).await
    }
    async fn atomic_enroll(&self, bundle: &AtomicEnrollBundle) -> labyrinth::Result<String> {
        self.inner.atomic_enroll(bundle).await
    }
    async fn get_epoch(&self, s: u64) -> labyrinth::Result<Option<Stored<Epoch>>> {
        self.inner.get_epoch(s).await
    }
    async fn list_epochs(&self) -> labyrinth::Result<Vec<Stored<Epoch>>> {
        self.inner.list_epochs().await
    }
    async fn create_epoch_member(&self, m: &EpochMember) -> labyrinth::Result<()> {
        self.inner.create_epoch_member(m).await
    }
    async fn list_epoch_members(&self, s: u64) -> labyrinth::Result<Vec<EpochMember>> {
        self.inner.list_epoch_members(s).await
    }
    async fn create_virtual_device(&self, v: &VirtualDevice) -> labyrinth::Result<()> {
        self.inner.create_virtual_device(v).await
    }
    async fn get_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<Option<VirtualDevice>> {
        self.inner.get_virtual_device(id).await
    }
    async fn list_virtual_devices(&self) -> labyrinth::Result<Vec<VirtualDevice>> {
        self.inner.list_virtual_devices().await
    }
    async fn list_virtual_device_records(
        &self,
    ) -> labyrinth::Result<Vec<labyrinth::Result<VirtualDevice>>> {
        self.inner.list_virtual_device_records().await
    }
    async fn touch_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
        self.inner.touch_virtual_device(id).await
    }
    async fn delete_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
        self.inner.delete_virtual_device(id).await
    }
    async fn append_owner_batch(&self, b: &OwnerBatch) -> labyrinth::Result<String> {
        self.inner.append_owner_batch(b).await
    }
    async fn list_owner_batches(
        &self,
        t: &str,
        r: TimeRange,
    ) -> labyrinth::Result<Vec<Stored<OwnerBatch>>> {
        self.inner.list_owner_batches(t, r).await
    }
    async fn publish_mailbox_keys(&self, r: &MailboxKeysRecord) -> labyrinth::Result<()> {
        self.inner.publish_mailbox_keys(r).await
    }
    async fn purge_mailbox(&self) -> labyrinth::Result<()> {
        if self.down.load(Ordering::SeqCst) {
            return Err(Error::Backend("fallback purge connection reset".into()));
        }
        self.inner.purge_mailbox().await
    }
    async fn delete_account_data(&self) -> labyrinth::Result<()> {
        Err(Error::NotSupported("delete_account_data"))
    }
}

/// Mailbox wrapper whose `delete_account_data` succeeds server-side (purging
/// the mailbox directly), exercising the server-side purge path.
#[derive(Clone)]
struct ServerSideMailbox {
    inner: Arc<MemoryMailbox>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MailboxStore for ServerSideMailbox {
    fn owner(&self) -> &str {
        self.inner.owner()
    }
    async fn create_device(&self, d: &Device) -> labyrinth::Result<()> {
        self.inner.create_device(d).await
    }
    async fn set_device_revoked(&self, k: &XVerifyingKey, at: &str) -> labyrinth::Result<()> {
        self.inner.set_device_revoked(k, at).await
    }
    async fn set_device_revocation(
        &self,
        k: &XVerifyingKey,
        at: &str,
        rev: &labyrinth::records::DeviceRevocationDef,
    ) -> labyrinth::Result<()> {
        self.inner.set_device_revocation(k, at, rev).await
    }
    async fn get_device(&self, k: &XVerifyingKey) -> labyrinth::Result<Option<Device>> {
        self.inner.get_device(k).await
    }
    async fn list_devices(&self) -> labyrinth::Result<Vec<Device>> {
        self.inner.list_devices().await
    }
    async fn create_epoch(&self, e: &Epoch, m: &[EpochMember]) -> labyrinth::Result<String> {
        self.inner.create_epoch(e, m).await
    }
    async fn atomic_enroll(&self, bundle: &AtomicEnrollBundle) -> labyrinth::Result<String> {
        self.inner.atomic_enroll(bundle).await
    }
    async fn get_epoch(&self, s: u64) -> labyrinth::Result<Option<Stored<Epoch>>> {
        self.inner.get_epoch(s).await
    }
    async fn list_epochs(&self) -> labyrinth::Result<Vec<Stored<Epoch>>> {
        self.inner.list_epochs().await
    }
    async fn create_epoch_member(&self, m: &EpochMember) -> labyrinth::Result<()> {
        self.inner.create_epoch_member(m).await
    }
    async fn list_epoch_members(&self, s: u64) -> labyrinth::Result<Vec<EpochMember>> {
        self.inner.list_epoch_members(s).await
    }
    async fn create_virtual_device(&self, v: &VirtualDevice) -> labyrinth::Result<()> {
        self.inner.create_virtual_device(v).await
    }
    async fn get_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<Option<VirtualDevice>> {
        self.inner.get_virtual_device(id).await
    }
    async fn list_virtual_devices(&self) -> labyrinth::Result<Vec<VirtualDevice>> {
        self.inner.list_virtual_devices().await
    }
    async fn list_virtual_device_records(
        &self,
    ) -> labyrinth::Result<Vec<labyrinth::Result<VirtualDevice>>> {
        self.inner.list_virtual_device_records().await
    }
    async fn touch_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
        self.inner.touch_virtual_device(id).await
    }
    async fn delete_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
        self.inner.delete_virtual_device(id).await
    }
    async fn append_owner_batch(&self, b: &OwnerBatch) -> labyrinth::Result<String> {
        self.inner.append_owner_batch(b).await
    }
    async fn list_owner_batches(
        &self,
        t: &str,
        r: TimeRange,
    ) -> labyrinth::Result<Vec<Stored<OwnerBatch>>> {
        self.inner.list_owner_batches(t, r).await
    }
    async fn publish_mailbox_keys(&self, r: &MailboxKeysRecord) -> labyrinth::Result<()> {
        self.inner.publish_mailbox_keys(r).await
    }
    async fn purge_mailbox(&self) -> labyrinth::Result<()> {
        self.inner.purge_mailbox().await
    }
    async fn delete_account_data(&self) -> labyrinth::Result<()> {
        self.inner.purge_mailbox().await
    }
}

#[test]
fn purge_account_server_side_deletes_v3_recovery_shares() {
    let net = MemoryBackend::new();
    net.register_chat_device(A, signer(1).0.verifying_key().to_bytes());
    let shares = MemoryShares::new(A);
    let server_mailbox = ServerSideMailbox {
        inner: Arc::new(net.mailbox(A)),
    };
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends(&net, Box::new(server_mailbox.clone()), A),
    ))
    .unwrap();
    alice.set_recovery_shares(Some(RecoveryShares::new(shares.boxed())));

    let r1 = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    let r2 = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    assert!(shares.contains(&r1.vdevice_id));
    assert!(shares.contains(&r2.vdevice_id));
    assert_eq!(shares.ids().len(), 2);

    let report = block_on(alice.purge_account()).unwrap();
    assert!(report.server_side);
    assert!(report.remote_pending.is_none());
    assert!(report.shares_not_deleted.is_empty());
    assert!(shares.ids().is_empty(), "all V3 shares must be deleted");
    assert!(
        block_on(server_mailbox.list_virtual_devices())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn purge_account_server_side_reports_share_deletion_errors_and_clears_local_state() {
    let net = MemoryBackend::new();
    net.register_chat_device(A, signer(1).0.verifying_key().to_bytes());
    net.register_chat_device(B, signer(2).0.verifying_key().to_bytes());
    let shares = MemoryShares::new(A);
    let server_mailbox = ServerSideMailbox {
        inner: Arc::new(net.mailbox(A)),
    };
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends(&net, Box::new(server_mailbox.clone()), A),
    ))
    .unwrap();
    alice.set_recovery_shares(Some(RecoveryShares::new(shares.boxed())));
    let _bob = block_on(Labyrinth::initialize(
        B,
        Box::new(signer(2)),
        backends(&net, Box::new(net.mailbox(B)), B),
    ))
    .unwrap();
    block_on(alice.resolve_roster(&[A, B])).unwrap();
    assert!(alice.peer_pin(B).is_some());

    let r1 = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    let r2 = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    assert!(shares.contains(&r1.vdevice_id));
    assert!(shares.contains(&r2.vdevice_id));

    shares.fail_delete(true);
    let mut report = block_on(alice.purge_account()).unwrap();
    assert!(report.server_side);
    assert!(
        matches!(report.remote_pending, Some(Error::Backend(_))),
        "failed share deletion must set remote_pending so retry is queued"
    );
    assert_eq!(report.shares_not_deleted.len(), 2);
    assert_eq!(report.pending_share_deletions().len(), 2);
    assert!(report.pending_share_deletions().contains(&r1.vdevice_id));
    assert!(report.pending_share_deletions().contains(&r2.vdevice_id));
    assert!(
        report
            .shares_not_deleted
            .iter()
            .all(|(_, err)| matches!(err, Error::Backend(_)))
    );
    // Local state was still cleared even though remote share deletion failed.
    assert!(alice.peer_pin(B).is_none());
    // The mailbox purge completed, so virtual device IDs are no longer in the mailbox.
    assert!(
        block_on(server_mailbox.list_virtual_devices())
            .unwrap()
            .is_empty()
    );
    assert_eq!(shares.ids().len(), 2);

    // Retrying via the mailbox alone (without persisted pending IDs) cannot find
    // the already-purged virtual devices.
    shares.fail_delete(false);
    block_on(delete_account_remote_with_shares(
        &server_mailbox,
        &[],
        Some(&shares),
        &[],
    ))
    .unwrap();
    assert_eq!(
        shares.ids().len(),
        2,
        "mailbox-based retry without persisted IDs cannot discover virtual device IDs after mailbox purge"
    );

    // Retrying from the returned report while ShareStore is still down fails and preserves pending IDs.
    shares.fail_delete(true);
    assert!(block_on(report.retry_failed_share_deletions(&shares)).is_err());
    assert_eq!(report.shares_not_deleted.len(), 2);
    assert_eq!(shares.ids().len(), 2);

    // Once ShareStore recovers, retrying from the returned report deletes all remaining shares.
    shares.fail_delete(false);
    block_on(report.retry_failed_share_deletions(&shares)).unwrap();
    assert!(report.shares_not_deleted.is_empty());
    assert!(shares.ids().is_empty());

    // Retrying from the report again is idempotent.
    block_on(report.retry_failed_share_deletions(&shares)).unwrap();
}

#[test]
fn restart_after_completed_mailbox_purge_replays_persisted_pending_share_ids() {
    let net = MemoryBackend::new();
    net.register_chat_device(A, signer(1).0.verifying_key().to_bytes());
    let shares = MemoryShares::new(A);
    let server_mailbox = ServerSideMailbox {
        inner: Arc::new(net.mailbox(A)),
    };
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends(&net, Box::new(server_mailbox.clone()), A),
    ))
    .unwrap();
    alice.set_recovery_shares(Some(RecoveryShares::new(shares.boxed())));

    let r1 = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    let r2 = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();

    // Mailbox deletion succeeds, but share deletion fails.
    shares.fail_delete(true);
    let report = block_on(alice.purge_account()).unwrap();
    assert!(report.server_side);
    assert!(report.remote_pending.is_some());
    let persisted_ids = report.pending_share_deletions();
    assert_eq!(persisted_ids.len(), 2);
    assert!(persisted_ids.contains(&r1.vdevice_id));
    assert!(persisted_ids.contains(&r2.vdevice_id));
    assert!(
        block_on(server_mailbox.list_virtual_devices())
            .unwrap()
            .is_empty(),
        "mailbox records are already gone before restart"
    );

    // Simulate process restart: drop both client and PurgeReport, keeping only
    // persisted_ids and the remote_pending flag.
    drop(report);
    drop(alice);

    // Omitting ShareStore when persisted pending share IDs exist must fail loudly.
    assert!(matches!(
        block_on(delete_account_remote_with_shares(
            &server_mailbox,
            &[],
            None,
            &persisted_ids,
        )),
        Err(Error::RecoveryShareUnavailable)
    ));
    assert_eq!(shares.ids().len(), 2);

    // While ShareStore is still down, replay returns Err and keeps shares untouched.
    assert!(
        block_on(delete_account_remote_with_shares(
            &server_mailbox,
            &[],
            Some(&shares),
            &persisted_ids,
        ))
        .is_err()
    );
    assert_eq!(shares.ids().len(), 2);

    // Once ShareStore recovers, replay deletes both shares even though the mailbox is empty.
    shares.fail_delete(false);
    block_on(delete_account_remote_with_shares(
        &server_mailbox,
        &[],
        Some(&shares),
        &persisted_ids,
    ))
    .unwrap();
    assert!(shares.ids().is_empty());

    // Replaying again is idempotent.
    block_on(delete_account_remote_with_shares(
        &server_mailbox,
        &[],
        Some(&shares),
        &persisted_ids,
    ))
    .unwrap();
}

#[test]
fn purge_account_fallback_deletes_v3_shares_and_reports_share_deletion_errors() {
    let net = MemoryBackend::new();
    net.register_chat_device(A, signer(1).0.verifying_key().to_bytes());
    let shares = MemoryShares::new(A);
    let fallback = FallbackMailbox::new(net.mailbox(A));
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends(&net, Box::new(fallback.clone()), A),
    ))
    .unwrap();
    alice.set_recovery_shares(Some(RecoveryShares::new(shares.boxed())));

    let r1 = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    assert!(shares.contains(&r1.vdevice_id));

    // When delete_share fails, the fallback path still completes and surfaces both
    // shares_not_deleted and remote_pending so retry is queued.
    shares.fail_delete(true);
    let report = block_on(alice.purge_account()).unwrap();
    assert!(!report.server_side);
    assert!(matches!(report.remote_pending, Some(Error::Backend(_))));
    assert_eq!(report.shares_not_deleted.len(), 1);
    assert_eq!(report.shares_not_deleted[0].0, r1.vdevice_id);
    assert!(matches!(report.shares_not_deleted[0].1, Error::Backend(_)));
    assert!(block_on(fallback.list_devices()).unwrap().is_empty());
    assert!(
        block_on(fallback.list_virtual_devices())
            .unwrap()
            .is_empty()
    );

    // Retry from the persisted pending IDs reported by PurgeReport after ShareStore recovers.
    let pending_ids = report.pending_share_deletions();
    assert_eq!(pending_ids, vec![r1.vdevice_id]);
    assert_eq!(
        block_on(retry_delete_v3_shares(&shares, &pending_ids)).len(),
        1
    );
    shares.fail_delete(false);
    assert!(block_on(retry_delete_v3_shares(&shares, &pending_ids)).is_empty());
    assert!(shares.ids().is_empty());
    assert!(block_on(retry_delete_v3_shares(&shares, &pending_ids)).is_empty());

    // Now test happy-path fallback share deletion.
    let net2 = MemoryBackend::new();
    net2.register_chat_device(A, signer(3).0.verifying_key().to_bytes());
    let shares2 = MemoryShares::new(A);
    let fallback2 = FallbackMailbox::new(net2.mailbox(A));
    let mut alice2 = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(3)),
        backends(&net2, Box::new(fallback2.clone()), A),
    ))
    .unwrap();
    alice2.set_recovery_shares(Some(RecoveryShares::new(shares2.boxed())));
    let r2 = block_on(alice2.create_recovery_code(Mechanism::Code)).unwrap();
    assert!(shares2.contains(&r2.vdevice_id));

    let report2 = block_on(alice2.purge_account()).unwrap();
    assert!(!report2.server_side);
    assert!(report2.remote_pending.is_none());
    assert!(report2.shares_not_deleted.is_empty());
    assert!(shares2.ids().is_empty());
}

#[test]
fn simultaneous_mailbox_and_share_failures_preserve_pending_ids_and_replay_cleanly() {
    // 1. Server-side delete_account_data failure + share deletion failure.
    let net = MemoryBackend::new();
    let down = Arc::new(AtomicBool::new(true));
    net.register_chat_device(A, signer(1).0.verifying_key().to_bytes());
    net.register_chat_device(B, signer(2).0.verifying_key().to_bytes());
    let shares = MemoryShares::new(A);
    let flaky = FlakyMailbox {
        inner: Arc::new(net.mailbox(A)),
        down: down.clone(),
    };
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends(&net, Box::new(flaky.clone()), A),
    ))
    .unwrap();
    alice.set_recovery_shares(Some(RecoveryShares::new(shares.boxed())));
    let _bob = block_on(Labyrinth::initialize(
        B,
        Box::new(signer(2)),
        backends(&net, Box::new(net.mailbox(B)), B),
    ))
    .unwrap();
    block_on(alice.resolve_roster(&[A, B])).unwrap();

    let r1 = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    let r2 = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    assert_eq!(shares.ids().len(), 2);

    // Both mailbox and ShareStore fail during purge_account.
    shares.fail_delete(true);
    let report = block_on(alice.purge_account()).unwrap();
    assert!(matches!(report.remote_pending, Some(Error::Backend(_))));
    assert!(!report.server_side);
    // Failed share IDs must be preserved even though delete_account_data returned Err.
    let pending_ids = report.pending_share_deletions();
    assert_eq!(pending_ids.len(), 2);
    assert!(pending_ids.contains(&r1.vdevice_id));
    assert!(pending_ids.contains(&r2.vdevice_id));
    // Local state was still cleared.
    assert!(alice.peer_pin(B).is_none());
    assert_eq!(shares.ids().len(), 2);

    // Mailbox recovers while ShareStore still fails: retry must fail BEFORE wiping
    // the mailbox so virtual devices remain intact for subsequent retries.
    down.store(false, Ordering::SeqCst);
    assert!(
        block_on(delete_account_remote_with_shares(
            &flaky,
            &[],
            Some(&shares),
            &pending_ids,
        ))
        .is_err()
    );
    assert_eq!(shares.ids().len(), 2);
    assert_eq!(block_on(flaky.list_virtual_devices()).unwrap().len(), 2);

    // ShareStore recovers while mailbox is down again: shares are deleted, mailbox fails.
    shares.fail_delete(false);
    down.store(true, Ordering::SeqCst);
    assert!(
        block_on(delete_account_remote_with_shares(
            &flaky,
            &[],
            Some(&shares),
            &pending_ids,
        ))
        .is_err()
    );
    assert!(shares.ids().is_empty());

    // Both up: retry finishes deleting the mailbox and is idempotent.
    down.store(false, Ordering::SeqCst);
    block_on(delete_account_remote_with_shares(
        &flaky,
        &[],
        Some(&shares),
        &pending_ids,
    ))
    .unwrap();
    assert!(shares.ids().is_empty());
    assert!(block_on(flaky.list_devices()).unwrap().is_empty());
    block_on(delete_account_remote_with_shares(
        &flaky,
        &[],
        Some(&shares),
        &pending_ids,
    ))
    .unwrap();

    // 2. Fallback purge_mailbox failure + share deletion failure.
    let net2 = MemoryBackend::new();
    let down2 = Arc::new(AtomicBool::new(true));
    net2.register_chat_device(A, signer(3).0.verifying_key().to_bytes());
    let shares2 = MemoryShares::new(A);
    let flaky_fallback = FallbackMailbox::with_down(net2.mailbox(A), down2.clone());
    let mut alice2 = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(3)),
        backends(&net2, Box::new(flaky_fallback.clone()), A),
    ))
    .unwrap();
    alice2.set_recovery_shares(Some(RecoveryShares::new(shares2.boxed())));
    let r3 = block_on(alice2.create_recovery_code(Mechanism::Code)).unwrap();

    shares2.fail_delete(true);
    let report2 = block_on(alice2.purge_account()).unwrap();
    assert!(matches!(report2.remote_pending, Some(Error::Backend(_))));
    assert!(!report2.server_side);
    assert_eq!(
        report2.pending_share_deletions(),
        vec![r3.vdevice_id],
        "fallback purge_mailbox error must not discard shares_not_deleted"
    );

    down2.store(false, Ordering::SeqCst);
    shares2.fail_delete(false);
    block_on(delete_account_remote_with_shares(
        &flaky_fallback,
        &[],
        Some(&shares2),
        &report2.pending_share_deletions(),
    ))
    .unwrap();
    assert!(shares2.ids().is_empty());
    assert!(block_on(flaky_fallback.list_devices()).unwrap().is_empty());
}

#[test]
fn delete_account_remote_with_shares_deletes_v3_shares_retries_on_failure_and_is_idempotent() {
    let net = MemoryBackend::new();
    let down = Arc::new(AtomicBool::new(true));
    net.register_chat_device(A, signer(1).0.verifying_key().to_bytes());
    let shares = MemoryShares::new(A);
    let flaky = FlakyMailbox {
        inner: Arc::new(net.mailbox(A)),
        down: down.clone(),
    };
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends(&net, Box::new(flaky.clone()), A),
    ))
    .unwrap();
    alice.set_recovery_shares(Some(RecoveryShares::new(shares.boxed())));
    let r1 = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    assert!(shares.contains(&r1.vdevice_id));

    // Mailbox is down during purge_account; local state clears, remote_pending is set,
    // and failed share IDs are preserved in PurgeReport.
    shares.fail_delete(true);
    let report = block_on(alice.purge_account()).unwrap();
    assert!(report.remote_pending.is_some());
    assert_eq!(report.pending_share_deletions(), vec![r1.vdevice_id]);
    assert!(shares.contains(&r1.vdevice_id));

    // Mailbox recovers, but ShareStore still fails: delete_account_remote_with_shares must fail
    // BEFORE wiping the mailbox so the virtual device record stays available for retry.
    down.store(false, Ordering::SeqCst);
    assert!(
        block_on(delete_account_remote_with_shares(
            &flaky,
            &[],
            Some(&shares),
            &report.pending_share_deletions(),
        ))
        .is_err()
    );
    assert!(shares.contains(&r1.vdevice_id));
    assert!(
        !block_on(flaky.list_virtual_devices()).unwrap().is_empty(),
        "virtual devices must remain until V3 share deletion succeeds"
    );

    // ShareStore recovers: retry deletes both the V3 share and the mailbox.
    shares.fail_delete(false);
    block_on(delete_account_remote_with_shares(
        &flaky,
        &[],
        Some(&shares),
        &report.pending_share_deletions(),
    ))
    .unwrap();
    assert!(shares.ids().is_empty());
    assert!(block_on(flaky.list_devices()).unwrap().is_empty());

    // Repeated calls remain idempotent.
    block_on(delete_account_remote_with_shares(
        &flaky,
        &[],
        Some(&shares),
        &report.pending_share_deletions(),
    ))
    .unwrap();
}

/// Configurable mailbox wrapper for testing confirmed Space absence
/// (`Error::NotFound("space")`) and transient listing / deletion errors.
#[derive(Clone)]
struct ControlledMailbox {
    inner: Arc<MemoryMailbox>,
    purged: Arc<AtomicBool>,
    list_error_when_purged: Arc<Mutex<Option<Error>>>,
    list_override_error: Arc<Mutex<Option<Error>>>,
    delete_account_override_error: Arc<Mutex<Option<Error>>>,
    purge_mailbox_override_error: Arc<Mutex<Option<Error>>>,
}

impl ControlledMailbox {
    fn new(inner: MemoryMailbox) -> Self {
        Self {
            inner: Arc::new(inner),
            purged: Arc::new(AtomicBool::new(false)),
            list_error_when_purged: Arc::new(Mutex::new(None)),
            list_override_error: Arc::new(Mutex::new(None)),
            delete_account_override_error: Arc::new(Mutex::new(None)),
            purge_mailbox_override_error: Arc::new(Mutex::new(None)),
        }
    }

    fn set_list_error_when_purged(&self, err: Option<Error>) {
        *self.list_error_when_purged.lock().unwrap() = err;
    }

    fn set_list_override_error(&self, err: Option<Error>) {
        *self.list_override_error.lock().unwrap() = err;
    }

    fn set_delete_account_override_error(&self, err: Option<Error>) {
        *self.delete_account_override_error.lock().unwrap() = err;
    }

    fn set_purge_mailbox_override_error(&self, err: Option<Error>) {
        *self.purge_mailbox_override_error.lock().unwrap() = err;
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MailboxStore for ControlledMailbox {
    fn owner(&self) -> &str {
        self.inner.owner()
    }
    async fn create_device(&self, d: &Device) -> labyrinth::Result<()> {
        self.inner.create_device(d).await
    }
    async fn set_device_revoked(&self, k: &XVerifyingKey, at: &str) -> labyrinth::Result<()> {
        self.inner.set_device_revoked(k, at).await
    }
    async fn set_device_revocation(
        &self,
        k: &XVerifyingKey,
        at: &str,
        rev: &labyrinth::records::DeviceRevocationDef,
    ) -> labyrinth::Result<()> {
        self.inner.set_device_revocation(k, at, rev).await
    }
    async fn get_device(&self, k: &XVerifyingKey) -> labyrinth::Result<Option<Device>> {
        self.inner.get_device(k).await
    }
    async fn list_devices(&self) -> labyrinth::Result<Vec<Device>> {
        self.inner.list_devices().await
    }
    async fn create_epoch(&self, e: &Epoch, m: &[EpochMember]) -> labyrinth::Result<String> {
        self.inner.create_epoch(e, m).await
    }
    async fn atomic_enroll(&self, bundle: &AtomicEnrollBundle) -> labyrinth::Result<String> {
        self.inner.atomic_enroll(bundle).await
    }
    async fn get_epoch(&self, s: u64) -> labyrinth::Result<Option<Stored<Epoch>>> {
        self.inner.get_epoch(s).await
    }
    async fn list_epochs(&self) -> labyrinth::Result<Vec<Stored<Epoch>>> {
        self.inner.list_epochs().await
    }
    async fn create_epoch_member(&self, m: &EpochMember) -> labyrinth::Result<()> {
        self.inner.create_epoch_member(m).await
    }
    async fn list_epoch_members(&self, s: u64) -> labyrinth::Result<Vec<EpochMember>> {
        self.inner.list_epoch_members(s).await
    }
    async fn create_virtual_device(&self, v: &VirtualDevice) -> labyrinth::Result<()> {
        self.inner.create_virtual_device(v).await
    }
    async fn get_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<Option<VirtualDevice>> {
        self.inner.get_virtual_device(id).await
    }
    async fn list_virtual_devices(&self) -> labyrinth::Result<Vec<VirtualDevice>> {
        if let Some(err) = self.list_override_error.lock().unwrap().clone() {
            return Err(err);
        }
        if self.purged.load(Ordering::SeqCst)
            && let Some(err) = self.list_error_when_purged.lock().unwrap().clone()
        {
            return Err(err);
        }
        self.inner.list_virtual_devices().await
    }
    async fn list_virtual_device_records(
        &self,
    ) -> labyrinth::Result<Vec<labyrinth::Result<VirtualDevice>>> {
        self.inner.list_virtual_device_records().await
    }
    async fn touch_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
        self.inner.touch_virtual_device(id).await
    }
    async fn delete_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
        self.inner.delete_virtual_device(id).await
    }
    async fn append_owner_batch(&self, b: &OwnerBatch) -> labyrinth::Result<String> {
        self.inner.append_owner_batch(b).await
    }
    async fn list_owner_batches(
        &self,
        t: &str,
        r: TimeRange,
    ) -> labyrinth::Result<Vec<Stored<OwnerBatch>>> {
        self.inner.list_owner_batches(t, r).await
    }
    async fn publish_mailbox_keys(&self, r: &MailboxKeysRecord) -> labyrinth::Result<()> {
        self.inner.publish_mailbox_keys(r).await
    }
    async fn purge_mailbox(&self) -> labyrinth::Result<()> {
        if let Some(err) = self.purge_mailbox_override_error.lock().unwrap().clone() {
            return Err(err);
        }
        self.inner.purge_mailbox().await?;
        self.purged.store(true, Ordering::SeqCst);
        Ok(())
    }
    async fn delete_account_data(&self) -> labyrinth::Result<()> {
        if let Some(err) = self.delete_account_override_error.lock().unwrap().clone() {
            return Err(err);
        }
        self.inner.purge_mailbox().await?;
        self.purged.store(true, Ordering::SeqCst);
        Ok(())
    }
}

struct FlakyPublisher {
    fail_retract: Arc<AtomicBool>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl KeyPublisher for FlakyPublisher {
    async fn publish(&self, _record: &MailboxKeysRecord) -> labyrinth::Result<()> {
        Ok(())
    }

    async fn retract(&self) -> labyrinth::Result<()> {
        if self.fail_retract.load(Ordering::SeqCst) {
            return Err(Error::Backend("publisher retract unavailable".into()));
        }
        Ok(())
    }
}

#[test]
fn restart_after_purged_space_not_found_replays_persisted_share_ids_and_checks_remote_ops() {
    let net = MemoryBackend::new();
    net.register_chat_device(A, signer(1).0.verifying_key().to_bytes());
    let shares = MemoryShares::new(A);
    let mailbox = ControlledMailbox::new(net.mailbox(A));
    // Once the mailbox Space is purged, listing virtual devices returns confirmed Space absence.
    mailbox.set_list_error_when_purged(Some(Error::NotFound("space")));

    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends(&net, Box::new(mailbox.clone()), A),
    ))
    .unwrap();
    alice.set_recovery_shares(Some(RecoveryShares::new(shares.boxed())));

    let r1 = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    let r2 = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    assert_eq!(shares.ids().len(), 2);

    // Mailbox deletion succeeds, but share deletion fails.
    shares.fail_delete(true);
    let report = block_on(alice.purge_account()).unwrap();
    assert!(report.server_side);
    assert!(report.remote_pending.is_some());
    let persisted_ids = report.pending_share_deletions();
    assert_eq!(persisted_ids.len(), 2);
    assert!(persisted_ids.contains(&r1.vdevice_id));
    assert!(persisted_ids.contains(&r2.vdevice_id));
    assert_eq!(
        block_on(mailbox.list_virtual_devices()).unwrap_err(),
        Error::NotFound("space"),
        "purged mailbox must report confirmed Space absence"
    );

    // Simulate process restart.
    drop(report);
    drop(alice);

    // 1. While ShareStore is still down, replay attempts persisted IDs despite NotFound("space")
    // and returns the share error (not NotFound("space") and not Ok(())).
    let err = block_on(delete_account_remote_with_shares(
        &mailbox,
        &[],
        Some(&shares),
        &persisted_ids,
    ))
    .unwrap_err();
    assert!(
        matches!(err, Error::Backend(_)),
        "expected share deletion backend error, got {err:?}"
    );
    assert_eq!(shares.ids().len(), 2);

    // 2. A missing Space alone must NOT mask a failing publisher retraction.
    let publisher = FlakyPublisher {
        fail_retract: Arc::new(AtomicBool::new(true)),
    };
    shares.fail_delete(false);
    let pub_err = block_on(delete_account_remote_with_shares(
        &mailbox,
        &[&publisher],
        Some(&shares),
        &persisted_ids,
    ))
    .unwrap_err();
    assert!(matches!(pub_err, Error::Backend(_)));
    assert_eq!(shares.ids().len(), 2);
    publisher.fail_retract.store(false, Ordering::SeqCst);

    // 3. When ShareStore recovers while delete_account_data still fails, persisted shares are
    // deleted independently of Space absence, AND the mailbox error is still returned so
    // pending work is preserved.
    mailbox.set_delete_account_override_error(Some(Error::Backend(
        "deleteAccountData unavailable".into(),
    )));
    let del_err = block_on(delete_account_remote_with_shares(
        &mailbox,
        &[&publisher],
        Some(&shares),
        &persisted_ids,
    ))
    .unwrap_err();
    assert!(matches!(del_err, Error::Backend(_)));
    assert!(
        shares.ids().is_empty(),
        "both persisted shares must be deleted even when list_virtual_devices returns NotFound(\"space\")"
    );

    // 4. When fallback purge_mailbox itself returns NotFound("space"), it is propagated rather
    // than silently treated as proof that every remote operation completed.
    mailbox.set_delete_account_override_error(Some(Error::NotSupported("delete_account_data")));
    mailbox.set_purge_mailbox_override_error(Some(Error::NotFound("space")));
    assert_eq!(
        block_on(delete_account_remote_with_shares(
            &mailbox,
            &[&publisher],
            Some(&shares),
            &persisted_ids,
        ))
        .unwrap_err(),
        Error::NotFound("space")
    );

    // 5. Once delete_account_data succeeds, replay returns Ok(()) even though listing the
    // purged mailbox returns NotFound("space"), and remains idempotent.
    mailbox.set_delete_account_override_error(None);
    mailbox.set_purge_mailbox_override_error(None);
    block_on(delete_account_remote_with_shares(
        &mailbox,
        &[&publisher],
        Some(&shares),
        &persisted_ids,
    ))
    .unwrap();
    block_on(delete_account_remote_with_shares(
        &mailbox,
        &[&publisher],
        Some(&shares),
        &persisted_ids,
    ))
    .unwrap();
}

#[test]
fn transient_mailbox_listing_error_replays_persisted_ids_and_preserves_pending_work() {
    let net = MemoryBackend::new();
    net.register_chat_device(A, signer(1).0.verifying_key().to_bytes());
    let shares = MemoryShares::new(A);
    let mailbox = ControlledMailbox::new(net.mailbox(A));

    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        backends(&net, Box::new(mailbox.clone()), A),
    ))
    .unwrap();
    alice.set_recovery_shares(Some(RecoveryShares::new(shares.boxed())));

    // Create two V3 recovery shares; pretend only r1 was persisted from an earlier failed
    // attempt while r2 still lives in the mailbox (e.g. created on another device).
    let r1 = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    let r2 = block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    assert_eq!(shares.ids().len(), 2);

    // Simulate a transient error when listing virtual devices from the mailbox.
    mailbox.set_list_override_error(Some(Error::Backend("transient list timeout".into())));

    // 1. Both listing and ShareStore fail: returns share error, preserves shares and mailbox.
    shares.fail_delete(true);
    let err = block_on(delete_account_remote_with_shares(
        &mailbox,
        &[],
        Some(&shares),
        &[r1.vdevice_id],
    ))
    .unwrap_err();
    assert!(matches!(err, Error::Backend(_)));
    assert!(shares.contains(&r1.vdevice_id));
    assert!(shares.contains(&r2.vdevice_id));
    assert!(!block_on(mailbox.list_devices()).unwrap().is_empty());

    // 2. ShareStore recovers while mailbox listing is still failing transiently:
    // persisted r1 MUST still be deleted independently of mailbox discovery,
    // AND the transient listing error MUST be returned WITHOUT wiping the mailbox
    // so undiscovered r2 stays discoverable for the next retry.
    shares.fail_delete(false);
    let list_err = block_on(delete_account_remote_with_shares(
        &mailbox,
        &[],
        Some(&shares),
        &[r1.vdevice_id],
    ))
    .unwrap_err();
    assert_eq!(
        list_err,
        Error::Backend("transient list timeout".into()),
        "transient listing error must be returned to preserve pending work"
    );
    assert!(
        !shares.contains(&r1.vdevice_id),
        "persisted share r1 must be deleted independently of mailbox discovery"
    );
    assert!(
        shares.contains(&r2.vdevice_id),
        "undiscovered share r2 cannot be deleted until listing recovers"
    );
    assert!(
        !block_on(mailbox.list_devices()).unwrap().is_empty(),
        "mailbox must NOT be wiped while virtual device listing failed transiently"
    );

    // 3. Listing recovers: retry discovers r2 from the mailbox, deletes it, wipes the mailbox,
    // and returns Ok(()).
    mailbox.set_list_override_error(None);
    block_on(delete_account_remote_with_shares(
        &mailbox,
        &[],
        Some(&shares),
        &[r1.vdevice_id],
    ))
    .unwrap();
    assert!(shares.ids().is_empty());
    assert!(block_on(mailbox.list_devices()).unwrap().is_empty());
}
