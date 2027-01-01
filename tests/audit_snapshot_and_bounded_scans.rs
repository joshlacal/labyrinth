//! Regression tests for bounded `epochMember` pagination, `DeviceIndex`
//! collision fallback, and single-snapshot multi-epoch audits in
//! `sync_epochs_inner` and `access_lost_since`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use futures::executor::block_on;
use labyrinth::Result;
use labyrinth::client::{
    Backends, Clock, CompositeDirectory, Labyrinth, RosterConfirmation, RosterStanding,
};
use labyrinth::mailbox::EpochPublic;
use labyrinth::records::{Bytes, Device, nsid};
use labyrinth::sign::Ed25519Transport;
use labyrinth::store::memory::MemoryBackend;
use labyrinth::store::space::host::MemorySpaceHost;
use labyrinth::store::space::{SpaceError, SpaceMailboxStore, SpaceRef, SpaceRpc, endpoint};
use labyrinth::store::{ChatDeviceKey, MailboxDirectory, MemberDeviceKey, SequencerReceiptKey};
use labyrinth::virtual_device::Mechanism;

const ALICE: &str = "did:plc:alice";
const BOB: &str = "did:plc:bob";
const CAROL: &str = "did:plc:carol";

#[derive(Clone, Default)]
struct TestClock(Arc<AtomicU64>);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        1_791_000_000_000 + self.0.fetch_add(1, Ordering::Relaxed)
    }
}

fn signer(seed: u8) -> Ed25519Transport {
    Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
}

fn tpub(seed: u8) -> [u8; 32] {
    signer(seed).0.verifying_key().to_bytes()
}

#[derive(Default, Debug)]
struct Counters {
    get_record_by_collection: BTreeMap<String, usize>,
    get_device_rkeys: Vec<String>,
    list_records_by_collection: BTreeMap<String, usize>,
    list_records_first_page_by_collection: BTreeMap<String, usize>,
    device_transport_keys: usize,
    active_reads: usize,
    peak_reads: usize,
    fail_directory: bool,
    fail_lists: bool,
}

impl Counters {
    fn reset(&mut self) {
        self.get_record_by_collection.clear();
        self.get_device_rkeys.clear();
        self.list_records_by_collection.clear();
        self.list_records_first_page_by_collection.clear();
        self.device_transport_keys = 0;
        self.peak_reads = 0;
    }

    fn get_count(&self, collection: &str) -> usize {
        self.get_record_by_collection
            .get(collection)
            .copied()
            .unwrap_or(0)
    }

    fn list_starts(&self, collection: &str) -> usize {
        self.list_records_first_page_by_collection
            .get(collection)
            .copied()
            .unwrap_or(0)
    }

    fn list_pages(&self, collection: &str) -> usize {
        self.list_records_by_collection
            .get(collection)
            .copied()
            .unwrap_or(0)
    }
}

// Make each directory or collection read pending for exactly one poll. This
// detects concurrent requests without timers or assumptions about the machine.
async fn pending_read(counters: &Mutex<Counters>) {
    {
        let mut counts = counters.lock().unwrap();
        counts.active_reads += 1;
        counts.peak_reads = counts.peak_reads.max(counts.active_reads);
    }
    let mut first_poll = true;
    std::future::poll_fn(|cx| {
        if std::mem::take(&mut first_poll) {
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    counters.lock().unwrap().active_reads -= 1;
}

struct CountingRpc {
    inner: Arc<dyn SpaceRpc>,
    counters: Arc<Mutex<Counters>>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl SpaceRpc for CountingRpc {
    async fn query(
        &self,
        nsid: &str,
        params: &[(&str, String)],
    ) -> core::result::Result<Vec<u8>, SpaceError> {
        {
            let mut c = self.counters.lock().unwrap();
            let collection = params
                .iter()
                .find(|(k, _)| *k == "collection")
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            if nsid == endpoint::GET_RECORD {
                *c.get_record_by_collection
                    .entry(collection.to_owned())
                    .or_default() += 1;
                if collection == nsid::DEVICE
                    && let Some((_, rkey)) = params.iter().find(|(k, _)| *k == "rkey")
                {
                    c.get_device_rkeys.push(rkey.clone());
                }
            } else if nsid == endpoint::LIST_RECORDS {
                *c.list_records_by_collection
                    .entry(collection.to_owned())
                    .or_default() += 1;
                if !params.iter().any(|(k, _)| *k == "cursor") {
                    *c.list_records_first_page_by_collection
                        .entry(collection.to_owned())
                        .or_default() += 1;
                }
            }
        }
        if nsid == endpoint::LIST_RECORDS {
            pending_read(&self.counters).await;
            if self.counters.lock().unwrap().fail_lists {
                return Err(SpaceError::named(403, "NotAuthorized", "fixture"));
            }
        }
        self.inner.query(nsid, params).await
    }

    async fn query_with_headers(
        &self,
        nsid: &str,
        params: &[(&str, String)],
        headers: &[(String, String)],
    ) -> core::result::Result<(Vec<(String, String)>, Vec<u8>), SpaceError> {
        self.inner.query_with_headers(nsid, params, headers).await
    }

    async fn procedure(
        &self,
        nsid: &str,
        body: &[u8],
    ) -> core::result::Result<Vec<u8>, SpaceError> {
        self.inner.procedure(nsid, body).await
    }

    fn guarantees_descending_rkey_order(&self) -> bool {
        self.inner.guarantees_descending_rkey_order()
    }
}

struct CountingDirectory {
    inner: Box<dyn MailboxDirectory>,
    counters: Arc<Mutex<Counters>>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MailboxDirectory for CountingDirectory {
    async fn latest(&self, did: &str) -> Result<Option<EpochPublic>> {
        self.inner.latest(did).await
    }

    async fn latest_two_source(&self, did: &str) -> Result<Option<EpochPublic>> {
        self.inner.latest_two_source(did).await
    }

    async fn epoch(&self, did: &str, seq: u64) -> Result<Option<EpochPublic>> {
        self.inner.epoch(did, seq).await
    }

    async fn epoch_chain(
        &self,
        did: &str,
    ) -> Result<Option<(Vec<labyrinth_protocol::EpochPublicHeader>, u64)>> {
        self.inner.epoch_chain(did).await
    }

    async fn device_transport_keys(&self, did: &str) -> Result<Vec<ChatDeviceKey>> {
        self.counters.lock().unwrap().device_transport_keys += 1;
        pending_read(&self.counters).await;
        if self.counters.lock().unwrap().fail_directory {
            return Err(labyrinth::Error::Backend("directory offline".into()));
        }
        self.inner.device_transport_keys(did).await
    }

    async fn member_device_keys(
        &self,
        thread_id: &str,
        did: &str,
    ) -> Result<Option<Vec<MemberDeviceKey>>> {
        self.inner.member_device_keys(thread_id, did).await
    }

    async fn sequencer_receipt_key(&self, thread_id: &str) -> Result<Option<SequencerReceiptKey>> {
        self.inner.sequencer_receipt_key(thread_id).await
    }
}

struct Harness {
    net: MemoryBackend,
    host: MemorySpaceHost,
    clock: TestClock,
    counters: Arc<Mutex<Counters>>,
    page_size: usize,
}

impl Harness {
    fn new(page_size: usize) -> Self {
        Self {
            net: MemoryBackend::new(),
            host: MemorySpaceHost::new(),
            clock: TestClock::default(),
            counters: Arc::default(),
            page_size,
        }
    }

    fn backends(&self, did: &str) -> Backends {
        let transport: Arc<dyn SpaceRpc> = Arc::new(CountingRpc {
            inner: self.host.client(did).into(),
            counters: self.counters.clone(),
        });
        let clock = self.clock.clone();
        let mailbox =
            SpaceMailboxStore::for_owner(did, transport, Box::new(self.net.pds_publisher(did)))
                .with_page_size(self.page_size)
                .with_clock(Arc::new(move || clock.now_ms()));
        let directory = CountingDirectory {
            inner: Box::new(CompositeDirectory::new(
                Box::new(self.net.directory()),
                Box::new(self.net.ds_directory()),
            )),
            counters: self.counters.clone(),
        };
        Backends {
            mailbox: Box::new(mailbox),
            threads: Box::new(self.net.threads(did)),
            directory: Box::new(directory),
            publishers: vec![Box::new(self.net.ds_publisher(did))],
            clock: Box::new(self.clock.clone()),
        }
    }

    fn init(&self, did: &str, seed: u8) -> Labyrinth {
        self.net.register_chat_device(did, tpub(seed));
        block_on(Labyrinth::initialize(
            did,
            Box::new(signer(seed)),
            self.backends(did),
        ))
        .unwrap()
    }

    fn enroll_sibling(&self, host_device: &mut Labyrinth, did: &str, seed: u8) -> Labyrinth {
        self.net.register_chat_device(did, tpub(seed));
        let setup = block_on(host_device.create_recovery_code(Mechanism::Code)).unwrap();
        let code = setup.code.format_grouped();
        let (sibling, _enrollment) = block_on(Labyrinth::restore_with_recovery_code(
            did,
            &code,
            Box::new(signer(seed)),
            self.backends(did),
        ))
        .unwrap();
        sibling
    }

    fn reset_counters(&self) {
        self.counters.lock().unwrap().reset();
    }
}

#[test]
fn unique_devices_issue_zero_get_device_calls_across_audit_sync_and_recovery() {
    let h = Harness::new(50);
    let mut phone = h.init(ALICE, 1);
    let _tablet = h.enroll_sibling(&mut phone, ALICE, 2);
    block_on(phone.sync_epochs()).unwrap();

    // 1. audit_members: zero get_device calls.
    h.reset_counters();
    let excluded = block_on(phone.audit_members()).unwrap();
    assert!(excluded.is_empty());
    {
        let c = h.counters.lock().unwrap();
        assert_eq!(c.get_count(nsid::DEVICE), 0);
        assert_eq!(c.list_starts(nsid::DEVICE), 1);
    }

    // 2. list_recovery_methods: zero get_device calls.
    h.reset_counters();
    let methods = block_on(phone.list_recovery_methods()).unwrap();
    assert_eq!(methods.len(), 1);
    {
        let c = h.counters.lock().unwrap();
        assert_eq!(c.get_count(nsid::DEVICE), 0);
        assert_eq!(c.list_starts(nsid::DEVICE), 1);
    }

    // 3. steady-state sync_epochs: zero get_device calls.
    h.reset_counters();
    let report = block_on(phone.sync_epochs()).unwrap();
    assert!(report.invalid_members.is_empty());
    {
        let c = h.counters.lock().unwrap();
        assert_eq!(c.get_count(nsid::DEVICE), 0);
        assert_eq!(c.list_starts(nsid::DEVICE), 1);
    }
}

#[test]
fn audit_and_recovery_overlap_reads_without_reusing_a_previous_snapshot() {
    let h = Harness::new(50);
    let mut phone = h.init(ALICE, 1);
    let setup = block_on(phone.create_recovery_code(Mechanism::Code)).unwrap();

    for _ in 0..2 {
        h.reset_counters();
        assert!(
            block_on(phone.sync_epochs())
                .unwrap()
                .invalid_members
                .is_empty()
        );
        assert_eq!(h.counters.lock().unwrap().peak_reads, 4);

        h.reset_counters();
        let methods = block_on(phone.list_recovery_methods()).unwrap();
        assert_eq!(methods.len(), 1);
        assert_eq!(methods[0].vdevice_id, setup.vdevice_id);
        let counts = h.counters.lock().unwrap();
        assert_eq!(counts.active_reads, 0);
        assert_eq!(counts.peak_reads, 4);
        assert_eq!(counts.device_transport_keys, 1);
        for collection in [nsid::DEVICE, nsid::EPOCH_MEMBER, nsid::VIRTUAL_DEVICE] {
            assert_eq!(counts.list_pages(collection), 1);
        }
    }
}

#[test]
fn audit_and_recovery_keep_distinct_directory_failure_policies() {
    let h = Harness::new(50);
    let mut phone = h.init(ALICE, 1);
    let setup = block_on(phone.create_recovery_code(Mechanism::Code)).unwrap();
    h.counters.lock().unwrap().fail_directory = true;
    // Recovery listing may tolerate an unavailable directory, but an audit
    // must still surface the directory error before any collection error.
    let methods = block_on(phone.list_recovery_methods()).unwrap();
    assert_eq!(methods[0].vdevice_id, setup.vdevice_id);
    h.counters.lock().unwrap().fail_lists = true;
    assert_eq!(
        block_on(phone.audit_members()).unwrap_err(),
        labyrinth::Error::Backend("directory offline".into())
    );
    assert_eq!(
        block_on(phone.list_recovery_methods()).unwrap_err(),
        labyrinth::Error::Forbidden
    );
}

#[test]
fn device_key_collision_falls_back_to_canonical_get_device() {
    let h = Harness::new(50);
    let mut phone = h.init(ALICE, 1);
    let _setup = block_on(phone.create_recovery_code(Mechanism::Code)).unwrap();
    let methods_before = block_on(phone.list_recovery_methods()).unwrap();
    assert_eq!(methods_before.len(), 1);
    let vdev_key = methods_before[0].device_key;
    let phone_key = phone.device_public().device_key_pub;

    // Plant two squatted device records at non-canonical rkeys sharing the
    // physical phone's and virtual device's `deviceKeyPubkey` with bogus
    // signatures so they would fail verification if chosen over canonical rkeys.
    let mb_space = SpaceRef::mailbox(ALICE);
    for (rkey, key, is_virtual) in [
        ("0000-squatted-phone", phone_key, false),
        ("0000-squatted-vdev", vdev_key, true),
    ] {
        let squatted = Device {
            type_: nsid::DEVICE.to_owned(),
            device_key_pubkey: Bytes::from_slice(&key.0),
            epoch_storage_key_pubkey: Bytes::from_slice(&[0xaa; 32]),
            epoch_storage_key_sig: Bytes::from_slice(&[0x00; 64]),
            epoch_storage_auth_key_pubkey: None,
            epoch_storage_auth_key_sig: None,
            r#virtual: is_virtual,
            chat_binding: None,
            revoked_at: None,
            revocation: None,
            created_at: "2026-01-01T00:00:00Z".to_owned(),
        };
        h.host.tamper(
            &mb_space,
            ALICE,
            nsid::DEVICE,
            rkey,
            serde_json::to_value(&squatted).unwrap(),
        );
    }

    // audit_members must fall back to get_device for the colliding keys and
    // accept the canonical records with zero exclusions.
    h.reset_counters();
    let excluded = block_on(phone.audit_members()).unwrap();
    assert!(
        excluded.is_empty(),
        "canonical device records must win: {excluded:?}"
    );
    {
        let c = h.counters.lock().unwrap();
        assert_eq!(c.get_count(nsid::DEVICE), 2);
        let expected: BTreeSet<String> = [hex::encode(phone_key.0), hex::encode(vdev_key.0)]
            .into_iter()
            .collect();
        let actual: BTreeSet<String> = c.get_device_rkeys.iter().cloned().collect();
        assert_eq!(actual, expected);
    }

    // list_recovery_methods must fall back to get_device for the colliding
    // virtual device key and still return the valid recovery method.
    h.reset_counters();
    let methods_after = block_on(phone.list_recovery_methods()).unwrap();
    assert_eq!(methods_after.len(), 1);
    assert_eq!(methods_after[0].device_key, vdev_key);
    {
        let c = h.counters.lock().unwrap();
        assert_eq!(c.get_count(nsid::DEVICE), 1);
        assert_eq!(c.get_device_rkeys, vec![hex::encode(vdev_key.0)]);
    }
}

#[test]
fn sync_epochs_and_access_lost_since_reuse_one_audit_snapshot_across_multiple_epochs() {
    let h = Harness::new(2);
    let mut phone = h.init(ALICE, 1);
    // Confirm a circle roster at epoch 0 so `access_lost_since(0)` will audit
    // every epoch from 0..=latest.
    let circle_id = "circle-snapshot-test";
    let circle_uri = format!("at:space/{ALICE}/blue.catbird.circle.encrypted/{circle_id}");
    let confirmation = RosterConfirmation {
        approved: [BOB, CAROL].into_iter().map(str::to_owned).collect(),
        ..RosterConfirmation::default()
    };
    let created =
        block_on(phone.confirm_circle_roster(circle_id, &circle_uri, &confirmation)).unwrap();
    assert_eq!(created.epoch, 0);

    // Enroll a sibling at epoch 1, then advance to epoch 4 using the sibling
    // so `phone` lags behind by 3 epochs (1..=4).
    let mut sibling1 = h.enroll_sibling(&mut phone, ALICE, 2);
    block_on(phone.sync_epochs()).unwrap();
    assert_eq!(phone.latest_epoch(), 1);

    let _sibling2 = h.enroll_sibling(&mut sibling1, ALICE, 3);
    let _sibling3 = h.enroll_sibling(&mut sibling1, ALICE, 4);
    let _sibling4 = h.enroll_sibling(&mut sibling1, ALICE, 5);
    block_on(sibling1.sync_epochs()).unwrap();
    assert_eq!(sibling1.latest_epoch(), 4);

    // Part A: `phone.sync_epochs()` catches up across epochs 1, 2, 3, 4 (4 epochs)
    // using ONE shared `AuditSnapshot` and ZERO `get_device` calls.
    h.reset_counters();
    let report = block_on(phone.sync_epochs()).unwrap();
    assert_eq!(report.from, 1);
    assert_eq!(report.to, 4);
    assert!(report.invalid_members.is_empty());
    {
        let c = h.counters.lock().unwrap();
        assert_eq!(
            c.get_count(nsid::DEVICE),
            3,
            "sync_epochs should only fetch the 3 chain_forward openers (epochs 2..=4), with zero per-member audit get_device calls"
        );
        // 3 verify_epoch_members_hash in chain_forward (epochs 2..=4)
        // + 1 verify_epoch_members_hash in verified_own (epoch 4)
        // + 1 AuditSnapshot::load for all 4 audited epochs (1..=4) = 5.
        assert_eq!(
            c.list_starts(nsid::DEVICE),
            5,
            "sync_epochs_inner should load devices once across all 4 audited epochs (plus 4 verify_epoch_members_hash calls)"
        );
        assert_eq!(
            c.list_starts(nsid::VIRTUAL_DEVICE),
            1,
            "sync_epochs_inner should list virtualDevice records once per snapshot"
        );
        assert_eq!(
            c.device_transport_keys, 6,
            "sync_epochs_inner should fetch device_transport_keys once per snapshot (plus chain_forward and verified_own checks)"
        );
        assert_eq!(
            c.list_starts(nsid::EPOCH_MEMBER),
            5,
            "sync_epochs_inner should issue one ranged epochMember scan across 1..=4 (plus 4 verify_epoch_members_hash scans)"
        );
    }

    // Part B: `phone.read_circle_roster(circle_id, None)` calls:
    //   1) `sync_epochs_for_archive` (steady-state at epoch 4 -> 1 snapshot)
    //   2) `access_lost_since(0)` across epochs 0..=4 (5 epochs -> 1 snapshot)
    // Total snapshot loads = 2 (instead of 1 + 5 = 6), with zero `get_device` calls.
    h.reset_counters();
    let (read, standing) = block_on(phone.read_circle_roster(circle_id, None))
        .unwrap()
        .unwrap();
    assert_eq!(read.epoch, 0);
    assert_eq!(standing, RosterStanding::Current);
    {
        let c = h.counters.lock().unwrap();
        assert_eq!(
            c.get_count(nsid::DEVICE),
            0,
            "access_lost_since should not issue per-member get_device calls"
        );
        assert_eq!(
            c.list_starts(nsid::DEVICE),
            2,
            "expected 1 list_devices for steady-state sync + 1 for access_lost_since(0..=4)"
        );
        assert_eq!(
            c.list_starts(nsid::VIRTUAL_DEVICE),
            2,
            "expected 1 list_virtual_device_records for sync + 1 for access_lost_since(0..=4)"
        );
        assert_eq!(
            c.device_transport_keys, 3,
            "expected 1 device_transport_keys for sync check + 1 for sync snapshot + 1 for access_lost_since(0..=4)"
        );
        assert_eq!(
            c.list_starts(nsid::EPOCH_MEMBER),
            2,
            "expected 1 bounded epochMember scan for sync + 1 ranged scan for access_lost_since(0..=4)"
        );
        // Steady-state sync reads epoch 4 once (1) + access_lost_since reads
        // epochs 4, 0, 1, 2, 3 once each (5) = 6 get_epoch calls (previously 17+).
        assert!(
            c.get_count(nsid::EPOCH) <= 8,
            "expected no duplicate epoch_record reads per epoch; got {}",
            c.get_count(nsid::EPOCH)
        );
    }

    // Part C: `SpaceClient` explicitly guarantees descending `rkey` order, so
    // auditing only the latest epoch (epoch 4) with `page_size = 2` must stop
    // paginating `epochMember` early instead of scanning all 5 epochs.
    h.reset_counters();
    let excluded = block_on(phone.audit_members()).unwrap();
    assert!(excluded.is_empty());
    let latest_only_pages = h.counters.lock().unwrap().list_pages(nsid::EPOCH_MEMBER);
    assert!(
        latest_only_pages < 8,
        "expected bounded epochMember pagination on SpaceClient to stop before scanning all epochs; fetched {latest_only_pages} pages"
    );
}
