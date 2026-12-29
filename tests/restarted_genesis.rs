//! Post-purge restarted genesis chains (`Start fresh` client half).
//!
//! When an account purges its mailbox via `mls-ds` `purgeMailbox`, the L-F01
//! rollback floor stays monotonic and the server returns `restartEpochNumber`
//! (`floor + 1`, or `0` if the account never had a chain). The restarted chain
//! begins with an unchained genesis epoch at `restartEpochNumber` (no
//! `previousEpochHead`, no `prevSig`, no encrypted back-links, opener member
//! without `encryptedEntropy`), and subsequent rotations, recovery bundles,
//! OTC enrollments, state reloads, pending directory replays, and peer re-pins
//! all operate cleanly from that restarted genesis.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::client::{Backends, Clock, CompositeDirectory, Labyrinth};
use labyrinth::records::MailboxKeysRecord;
use labyrinth::sign::{Ed25519Transport, TransportSigner};
use labyrinth::store::memory::MemoryBackend;
use labyrinth::store::space::host::MemorySpaceHost;
use labyrinth::store::space::{MAILBOX_SKEY, MAILBOX_SPACE_TYPE, SpaceRpc, endpoint};
use labyrinth::store::{KeyPublisher, MailboxDirectory, MailboxStore};
use labyrinth::virtual_device::Mechanism;
use serde_json::json;

const ALICE: &str = "did:plc:alice-restart";
const BOB: &str = "did:plc:bob-peer";

#[derive(Clone, Default)]
struct TestClock(Arc<AtomicU64>);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        1_791_500_000_000 + self.0.fetch_add(1, Ordering::Relaxed)
    }
}

fn signer(seed: u8) -> Ed25519Transport {
    Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
}

#[derive(Clone, Default)]
struct Down(Arc<AtomicBool>);
impl Down {
    fn set(&self, v: bool) {
        self.0.store(v, Ordering::Relaxed)
    }
    fn get(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

struct FlakyPublisher {
    inner: Box<dyn KeyPublisher>,
    down: Down,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl KeyPublisher for FlakyPublisher {
    async fn publish(&self, record: &MailboxKeysRecord) -> labyrinth::Result<()> {
        if self.down.get() {
            return Err(Error::Backend("ds temporarily unreachable".into()));
        }
        self.inner.publish(record).await
    }

    async fn retract(&self) -> labyrinth::Result<()> {
        self.inner.retract().await
    }
}

fn backends_for(
    net: &MemoryBackend,
    did: &str,
    clock: &TestClock,
    ds_down: Option<&Down>,
) -> Backends {
    let ds_pub: Box<dyn KeyPublisher> = match ds_down {
        Some(down) => Box::new(FlakyPublisher {
            inner: Box::new(net.ds_publisher(did)),
            down: down.clone(),
        }),
        None => Box::new(net.ds_publisher(did)),
    };
    Backends {
        mailbox: Box::new(net.mailbox(did)),
        threads: Box::new(net.threads(did)),
        directory: Box::new(CompositeDirectory::new(
            Box::new(net.directory()),
            Box::new(net.ds_directory()),
        )),
        publishers: vec![ds_pub],
        clock: Box::new(clock.clone()),
    }
}

#[test]
fn restarted_genesis_supports_recovery_restore_otc_state_reload_and_peer_repin() {
    block_on(async {
        let net = MemoryBackend::new();
        let clock = TestClock::default();

        net.register_chat_device(ALICE, signer(1).transport_public_key());
        net.register_chat_device(ALICE, signer(2).transport_public_key());
        net.register_chat_device(ALICE, signer(3).transport_public_key());
        net.register_chat_device(BOB, signer(9).transport_public_key());

        // 1. Alice builds an initial chain [0, 1] and Bob pins Alice at epoch 1.
        let mut alice = Labyrinth::initialize(
            ALICE,
            Box::new(signer(1)),
            backends_for(&net, ALICE, &clock, None),
        )
        .await
        .expect("initial genesis at 0");
        let _old_setup = alice
            .create_recovery_code(Mechanism::Code)
            .await
            .expect("create recovery code at epoch 0");
        alice.rotate_epoch().await.expect("rotate 0 -> 1");
        assert_eq!(alice.latest_epoch(), 1);

        let mut bob = Labyrinth::initialize(
            BOB,
            Box::new(signer(9)),
            backends_for(&net, BOB, &clock, None),
        )
        .await
        .expect("bob genesis");
        let old_proposal = bob.propose_repin(ALICE).await.expect("bob proposes alice");
        assert_eq!(old_proposal.offered_seq, 1);
        bob.repin_peer(ALICE, &old_proposal.offered_head)
            .await
            .expect("bob pins alice epoch 1");

        // 2. Simulate Start fresh: purge DS heads monotonically (restartEpochNumber = 2)
        //    and delete Alice's old mailbox records while keeping public PDS history
        //    (just as nest forbids deleteRecord on blue.catbird.partridge.mailboxKeys).
        let restart_epoch = net.purge_ds_heads_monotonic(ALICE);
        assert_eq!(restart_epoch, 2);
        // Idempotent second purge repeats 2.
        assert_eq!(net.purge_ds_heads_monotonic(ALICE), 2);
        net.clear_mailbox_for_start_fresh_test(ALICE);

        // 3. Re-initialize Alice at restartEpochNumber = 2 with no prev_head/prev_sig.
        let (fresh_alice, unfinished) = Labyrinth::initialize_at_with_report(
            ALICE,
            restart_epoch,
            Box::new(signer(1)),
            backends_for(&net, ALICE, &clock, None),
        )
        .await
        .expect("restarted genesis at epoch 2");
        assert!(
            unfinished.is_none(),
            "both PDS and DS should accept epoch 2"
        );
        assert_eq!(fresh_alice.latest_epoch(), 2);

        let comp = CompositeDirectory::new(Box::new(net.directory()), Box::new(net.ds_directory()));
        let anchored = comp
            .latest(ALICE)
            .await
            .expect("composite latest")
            .expect("epoch 2 anchored");
        assert_eq!(anchored.seq, 2);
        assert!(anchored.is_genesis());

        // 4. Reload from exported state on epoch 2 (single restarted-genesis epoch).
        let saved = fresh_alice.export_state().expect("export state at epoch 2");
        let mut reloaded = Labyrinth::from_state(
            &saved,
            ALICE,
            Box::new(signer(1)),
            backends_for(&net, ALICE, &clock, None),
        )
        .await
        .expect("from_state on restarted genesis");
        reloaded
            .sync_epochs()
            .await
            .expect("sync_epochs on restarted genesis");
        assert_eq!(reloaded.latest_epoch(), 2);

        // 5. Bob can propose_repin and repin_peer directly onto Alice's restarted epoch 2!
        let repin_at_2 = bob
            .propose_repin(ALICE)
            .await
            .expect("bob can propose repin on restarted genesis epoch 2");
        assert_eq!(repin_at_2.pinned_seq, Some(1));
        assert_eq!(repin_at_2.offered_seq, 2);
        bob.repin_peer(ALICE, &repin_at_2.offered_head)
            .await
            .expect("bob repins to epoch 2");

        // 6. Add recovery code on epoch 2, rotate 2 -> 3, then device 2 restores -> 4.
        let recovery = reloaded
            .create_recovery_code(Mechanism::Code)
            .await
            .expect("create recovery code on restarted chain");
        reloaded.rotate_epoch().await.expect("rotate 2 -> 3");
        assert_eq!(reloaded.latest_epoch(), 3);

        let (mut alice_dev2, enrollment) = Labyrinth::restore_with_recovery_code(
            ALICE,
            &recovery.code.to_string(),
            Box::new(signer(2)),
            backends_for(&net, ALICE, &clock, None),
        )
        .await
        .expect("restore recovery code on restarted chain");
        assert!(enrollment.unfinished.is_none());
        assert_eq!(alice_dev2.latest_epoch(), 4);

        // 7. Device 2 links device 3 via OTC (4 -> 5), and device 1 syncs 3 -> 5.
        let mut responder = alice_dev2.otc_offer().expect("otc offer");
        let code = responder.code().as_str().to_string();
        let (initiator, init_msg) = Labyrinth::otc_start(ALICE, &code).expect("otc start");
        let response = alice_dev2
            .otc_respond(&mut responder, &init_msg)
            .await
            .expect("otc respond");
        let (alice_dev3, otc_enroll) = Labyrinth::enroll_via_otc(
            ALICE,
            initiator,
            &response.message,
            &response.sealed_payload,
            Box::new(signer(3)),
            backends_for(&net, ALICE, &clock, None),
        )
        .await
        .expect("otc enroll on restarted chain");
        assert!(otc_enroll.unfinished.is_none());
        assert_eq!(alice_dev3.latest_epoch(), 5);

        let report = reloaded
            .sync_epochs()
            .await
            .expect("device 1 catches up to 5");
        assert_eq!(report.from, 3);
        assert_eq!(report.to, 5);

        // 8. A fresh peer (or Bob re-pinning) verifies the multi-epoch restarted chain 2..=5.
        let repin_at_5 = bob
            .propose_repin(ALICE)
            .await
            .expect("bob verifies restarted chain 2..=5");
        assert_eq!(repin_at_5.offered_seq, 5);
        bob.repin_peer(ALICE, &repin_at_5.offered_head)
            .await
            .expect("bob repins to epoch 5");
    });
}

#[test]
fn pending_directory_publication_retry_replays_from_restarted_genesis_not_zero() {
    block_on(async {
        let net = MemoryBackend::new();
        let clock = TestClock::default();
        let ds_down = Down::default();
        net.register_chat_device(ALICE, signer(11).transport_public_key());

        // Establish 0 -> 1, then purge monotonically -> restartEpochNumber = 2.
        let mut first = Labyrinth::initialize(
            ALICE,
            Box::new(signer(11)),
            backends_for(&net, ALICE, &clock, None),
        )
        .await
        .unwrap();
        let _ = first.create_recovery_code(Mechanism::Code).await.unwrap();
        first.rotate_epoch().await.unwrap();
        let restart_epoch = net.purge_ds_heads_monotonic(ALICE);
        assert_eq!(restart_epoch, 2);
        net.clear_mailbox_for_start_fresh_test(ALICE);

        // Part A: DS publisher fails during restarted genesis initialization -> pending epoch 2.
        ds_down.set(true);
        let (mut restarted, unfinished) = Labyrinth::initialize_at_with_report(
            ALICE,
            restart_epoch,
            Box::new(signer(11)),
            backends_for(&net, ALICE, &clock, Some(&ds_down)),
        )
        .await
        .expect("local restarted genesis succeeds even when DS publish fails");
        assert!(unfinished.is_some());
        assert_eq!(restarted.pending_directory_epoch(), Some(2));

        // Recover DS publisher and retry: must replay [2] without trying to read epoch 0.
        ds_down.set(false);
        let retried = restarted
            .retry_pending_directory_publication()
            .await
            .expect("retry replays restarted genesis epoch 2");
        assert!(retried);
        assert_eq!(restarted.pending_directory_epoch(), None);

        // Part B: DS publisher fails during rotation 2 -> 3 -> pending epoch 3.
        ds_down.set(true);
        let err = restarted
            .rotate_epoch()
            .await
            .expect_err("unanchored rotation returns the directory publisher error");
        assert!(
            matches!(err, labyrinth::Error::Backend(_)),
            "expected Backend error, got {err:?}"
        );
        assert_eq!(restarted.latest_epoch(), 3);
        assert_eq!(restarted.pending_directory_epoch(), Some(3));

        // Recover DS publisher and retry: backward walk stops at restarted genesis 2 (not 0)
        // and anchors epoch 3 on DS.
        ds_down.set(false);
        let retried = restarted
            .retry_pending_directory_publication()
            .await
            .expect("retry replays from restarted genesis 2..=3");
        assert!(retried);
        assert_eq!(restarted.pending_directory_epoch(), None);

        let ds_latest = net
            .ds_directory()
            .latest(ALICE)
            .await
            .unwrap()
            .expect("DS received 2 and 3");
        assert_eq!(ds_latest.seq, 3);
    });
}

#[test]
fn space_host_delete_space_removes_space_and_allows_recreation() {
    let host = MemorySpaceHost::default();
    let alice = host.client(ALICE);
    let bob = host.client(BOB);
    let space_uri = format!("at:space/{ALICE}/{MAILBOX_SPACE_TYPE}/{MAILBOX_SKEY}");

    let create_body = serde_json::to_vec(&json!({
        "spaceType": MAILBOX_SPACE_TYPE,
        "skey": MAILBOX_SKEY,
        "policy": { "$type": "com.atproto.personalspace.policy" },
    }))
    .unwrap();
    let delete_body = serde_json::to_vec(&json!({ "space": space_uri })).unwrap();

    block_on(alice.procedure(endpoint::CREATE_SPACE, &create_body)).expect("createSpace");

    // Non-authority cannot delete Alice's Space.
    let err = block_on(bob.procedure(endpoint::DELETE_SPACE, &delete_body))
        .expect_err("non-authority delete must fail");
    assert_eq!(err.status, 403);

    // Authority deletes Space; a repeat delete answers SpaceNotFound.
    block_on(alice.procedure(endpoint::DELETE_SPACE, &delete_body)).expect("owner deleteSpace");
    let missing = block_on(alice.procedure(endpoint::DELETE_SPACE, &delete_body))
        .expect_err("second delete answers SpaceNotFound");
    assert_eq!(missing.error.as_deref(), Some("SpaceNotFound"));

    // Owner can immediately create a fresh mailbox Space at the same URI.
    block_on(alice.procedure(endpoint::CREATE_SPACE, &create_body))
        .expect("re-create after deleteSpace");
}

/// A genesis that `mls-ds` refuses (a device still waiting for approval, say) must not
/// reach the PDS: the public per-epoch `mailboxKeys` snapshot is create-only, so a copy
/// written there would hold the epoch number for good.
#[test]
fn a_genesis_refused_by_mls_ds_leaves_no_public_snapshot() {
    block_on(async {
        let net = MemoryBackend::new();
        let clock = TestClock::default();
        net.register_chat_device(ALICE, signer(1).transport_public_key());
        let ds_down = Down::default();
        ds_down.set(true);
        let (mut alice, unfinished) = Labyrinth::initialize_with_report(
            ALICE,
            Box::new(signer(1)),
            backends_for(&net, ALICE, &clock, Some(&ds_down)),
        )
        .await
        .expect("genesis is created locally");
        assert_eq!(
            unfinished,
            Some(Error::Backend("ds temporarily unreachable".into()))
        );
        assert!(
            net.directory().latest(ALICE).await.unwrap().is_none(),
            "nothing may be published to the PDS before mls-ds takes the head"
        );

        // Once mls-ds answers, the same genesis reaches both directories.
        ds_down.set(false);
        alice.finish_initialize().await.expect("retry publishes");
        let comp = CompositeDirectory::new(Box::new(net.directory()), Box::new(net.ds_directory()));
        assert_eq!(comp.latest(ALICE).await.unwrap().expect("anchored").seq, 0);
    });
}

/// Builds released before the rule above could leave such a snapshot behind: the PDS
/// took a genesis that `mls-ds` refused. `purgeMailbox` on an account with no head chain
/// answers `restartEpochNumber = 0`, and a new genesis at 0 then collides with the
/// orphan: `mls-ds` takes the new head, the PDS keeps the old one, and the strict
/// directory reports a fork at the same number on both sides.
///
/// Purging again moves the restart past the orphan: the first restart left a head on
/// `mls-ds`, so the floor rises to it and the next genesis starts one higher, at a
/// number the PDS has never seen.
#[test]
fn start_fresh_over_an_orphaned_pds_genesis_forks_until_the_restart_moves_past_it() {
    block_on(async {
        let net = MemoryBackend::new();
        let clock = TestClock::default();
        net.register_chat_device(ALICE, signer(1).transport_public_key());
        net.register_chat_device(ALICE, signer(2).transport_public_key());
        net.register_chat_device(ALICE, signer(3).transport_public_key());

        // 1. An orphan: a genesis made elsewhere, copied to this PDS only.
        let elsewhere = MemoryBackend::new();
        elsewhere.register_chat_device(ALICE, signer(1).transport_public_key());
        Labyrinth::initialize(
            ALICE,
            Box::new(signer(1)),
            backends_for(&elsewhere, ALICE, &clock, None),
        )
        .await
        .expect("genesis elsewhere");
        let orphan = elsewhere
            .directory()
            .latest(ALICE)
            .await
            .unwrap()
            .expect("published elsewhere");
        let orphan = MailboxKeysRecord::from_public(
            &orphan,
            None,
            labyrinth::records::datetime_from_ms(clock.now_ms()),
        );
        net.mailbox(ALICE)
            .publish_mailbox_keys(&orphan)
            .await
            .expect("orphan snapshot on the PDS");
        let strict =
            || CompositeDirectory::new(Box::new(net.directory()), Box::new(net.ds_directory()));
        assert!(matches!(
            strict().latest(ALICE).await,
            Err(Error::DirectoryIncomplete {
                pds_present: true,
                ds_present: false
            })
        ));

        // 2. Start fresh from a new install. No chain was ever on mls-ds, so it restarts at 0.
        let restart = net.purge_ds_heads_monotonic(ALICE);
        assert_eq!(restart, 0);
        net.clear_mailbox_for_start_fresh_test(ALICE);
        let (_collided, unfinished) = Labyrinth::initialize_at_with_report(
            ALICE,
            restart,
            Box::new(signer(2)),
            backends_for(&net, ALICE, &clock, None),
        )
        .await
        .expect("restarted genesis is created locally");
        assert_eq!(
            unfinished,
            Some(Error::DirectoryFork { pds: 0, ds: 0 }),
            "the PDS keeps the orphaned epoch 0"
        );

        // 3. Start fresh again. The floor is now 0, so the chain restarts at 1.
        let restart = net.purge_ds_heads_monotonic(ALICE);
        assert_eq!(restart, 1);
        net.clear_mailbox_for_start_fresh_test(ALICE);
        let (fresh, unfinished) = Labyrinth::initialize_at_with_report(
            ALICE,
            restart,
            Box::new(signer(3)),
            backends_for(&net, ALICE, &clock, None),
        )
        .await
        .expect("restarted genesis at epoch 1");
        assert_eq!(unfinished, None);
        assert_eq!(fresh.latest_epoch(), 1);
        let anchored = strict()
            .latest(ALICE)
            .await
            .expect("directories agree")
            .expect("epoch 1 anchored");
        assert_eq!(anchored.seq, 1);
        assert!(anchored.is_genesis());
    });
}

/// A restarted chain has no epoch below its genesis. The recent-keys window
/// (Circles wraps to "current and previous") must end at that genesis instead
/// of failing with `NotFound("epoch")` for the purged predecessor, and must
/// still reach back across rotations made after the restart.
#[test]
fn recent_mailbox_keys_stop_at_a_restarted_genesis() {
    block_on(async {
        let net = MemoryBackend::new();
        let clock = TestClock::default();
        net.register_chat_device(ALICE, signer(1).transport_public_key());

        let alice = Labyrinth::initialize(
            ALICE,
            Box::new(signer(1)),
            backends_for(&net, ALICE, &clock, None),
        )
        .await
        .expect("initial genesis at 0");
        assert_eq!(alice.latest_epoch(), 0);

        let restart_epoch = net.purge_ds_heads_monotonic(ALICE);
        assert_eq!(restart_epoch, 1);
        net.clear_mailbox_for_start_fresh_test(ALICE);
        let (mut fresh, unfinished) = Labyrinth::initialize_at_with_report(
            ALICE,
            restart_epoch,
            Box::new(signer(1)),
            backends_for(&net, ALICE, &clock, None),
        )
        .await
        .expect("restarted genesis at epoch 1");
        assert!(unfinished.is_none());
        assert_eq!(fresh.latest_epoch(), 1);

        let pairs = fresh
            .current_and_previous_mailbox_keys()
            .await
            .expect("window ends at the restarted genesis");
        assert_eq!(pairs.iter().map(|p| p.0).collect::<Vec<_>>(), vec![1]);
        assert_eq!(pairs[0].1, fresh.latest_public().unwrap().head);

        fresh.rotate_epoch().await.expect("rotate 1 -> 2");
        let window = fresh
            .recent_mailbox_keys(8)
            .await
            .expect("window after a post-restart rotation");
        assert_eq!(window.iter().map(|p| p.0).collect::<Vec<_>>(), vec![2, 1]);
    });
}

#[test]
fn monotonic_restart_with_composite_directory_excludes_only_reset_peer_and_repins_after_genesis_revocation()
 {
    const CAROL: &str = "did:plc:carol-peer";
    block_on(async {
        let net = MemoryBackend::new();
        let clock = TestClock::default();

        net.register_chat_device(ALICE, signer(1).transport_public_key());
        net.register_chat_device(ALICE, signer(2).transport_public_key());
        net.register_chat_device(BOB, signer(9).transport_public_key());
        net.register_chat_device(CAROL, signer(10).transport_public_key());

        // 1. Alice builds [0, 1], Carol initializes at 0, and Bob pins both.
        let mut alice = Labyrinth::initialize(
            ALICE,
            Box::new(signer(1)),
            backends_for(&net, ALICE, &clock, None),
        )
        .await
        .expect("alice initial genesis");
        alice.rotate_epoch().await.expect("alice rotate 0 -> 1");
        assert_eq!(alice.latest_epoch(), 1);

        let _carol = Labyrinth::initialize(
            CAROL,
            Box::new(signer(10)),
            backends_for(&net, CAROL, &clock, None),
        )
        .await
        .expect("carol genesis");

        let mut bob = Labyrinth::initialize(
            BOB,
            Box::new(signer(9)),
            backends_for(&net, BOB, &clock, None),
        )
        .await
        .expect("bob genesis");

        let initial = bob
            .resolve_roster_report(&[BOB, ALICE, CAROL])
            .await
            .expect("initial group roster");
        assert!(initial.excluded.is_empty());
        assert_eq!(bob.peer_pin(ALICE).unwrap().seq, 1);

        // 2. Alice purges monotonically (restartEpochNumber = 2) and starts fresh at N + 1 = 2.
        let restart_epoch = net.purge_ds_heads_monotonic(ALICE);
        assert_eq!(restart_epoch, 2);
        net.clear_mailbox_for_start_fresh_test(ALICE);
        let (mut fresh_alice, unfinished) = Labyrinth::initialize_at_with_report(
            ALICE,
            restart_epoch,
            Box::new(signer(1)),
            backends_for(&net, ALICE, &clock, None),
        )
        .await
        .expect("alice restarted genesis at 2");
        assert!(unfinished.is_none());

        // Strict resolve_roster fails closed; resolve_roster_report excludes only Alice.
        assert_eq!(
            bob.resolve_roster(&[BOB, ALICE, CAROL]).await.unwrap_err(),
            Error::EpochRollback {
                pinned: 1,
                offered: 2,
            }
        );
        let report_at_2 = bob
            .resolve_roster_report(&[BOB, ALICE, CAROL])
            .await
            .expect("group roster excludes only reset peer at N + 1");
        assert_eq!(
            report_at_2
                .roster
                .iter()
                .map(|(d, _)| d.as_str())
                .collect::<Vec<_>>(),
            vec![CAROL, BOB]
        );
        assert_eq!(report_at_2.excluded.len(), 1);
        assert_eq!(report_at_2.excluded[0].did, ALICE);
        assert_eq!(
            report_at_2.excluded[0].error,
            Error::EpochRollback {
                pinned: 1,
                offered: 2,
            }
        );

        // 3. Alice rotates further on the restarted chain (2 -> 3 -> 4) while DS
        //    has purged pre-reset epochs 0 and 1. CompositeDirectory's epoch_chain
        //    starts at genesis 2 > pin.seq (1), so Bob still gets EpochRollback.
        let recovery = fresh_alice
            .create_recovery_code(Mechanism::Code)
            .await
            .expect("recovery code on restarted chain");
        fresh_alice.rotate_epoch().await.expect("rotate 2 -> 3");
        fresh_alice.rotate_epoch().await.expect("rotate 3 -> 4");
        assert_eq!(fresh_alice.latest_epoch(), 4);

        let report_at_4 = bob
            .resolve_roster_report(&[BOB, ALICE, CAROL])
            .await
            .expect("group roster excludes only reset peer at N + k");
        assert_eq!(
            report_at_4
                .roster
                .iter()
                .map(|(d, _)| d.as_str())
                .collect::<Vec<_>>(),
            vec![CAROL, BOB]
        );
        assert_eq!(report_at_4.excluded.len(), 1);
        assert_eq!(report_at_4.excluded[0].did, ALICE);
        assert_eq!(
            report_at_4.excluded[0].error,
            Error::EpochRollback {
                pinned: 1,
                offered: 4,
            }
        );

        // 4. Alice upgrades to device 2 and revokes restarted-genesis device 1.
        let (mut alice_dev2, enrollment) = Labyrinth::restore_with_recovery_code(
            ALICE,
            &recovery.code.to_string(),
            Box::new(signer(2)),
            backends_for(&net, ALICE, &clock, None),
        )
        .await
        .expect("alice device 2 restores");
        assert!(enrollment.unfinished.is_none());
        let dev1_pub = fresh_alice.device_public().device_key_pub;
        net.remove_chat_device(ALICE, signer(1).transport_public_key(), clock.now_ms());
        alice_dev2
            .revoke_device(&dev1_pub)
            .await
            .expect("device 2 revokes genesis device 1");
        assert_eq!(alice_dev2.latest_epoch(), 6);

        // 5. Bob can still propose_repin and repin_peer onto Alice's restarted
        //    chain because genesis (epoch 2) was signed by a historically verified
        //    (now Revoked) device and latest (epoch 6) is attested by active device 2.
        let proposal = bob
            .propose_repin(ALICE)
            .await
            .expect("propose_repin succeeds after genesis device revocation");
        assert_eq!(proposal.pinned_seq, Some(1));
        assert_eq!(proposal.offered_seq, 6);
        assert_eq!(
            proposal.offered_head,
            alice_dev2.latest_public().unwrap().head
        );

        bob.repin_peer(ALICE, &proposal.offered_head)
            .await
            .expect("repin_peer succeeds after genesis device revocation");

        let recovered = bob
            .resolve_roster_report(&[BOB, ALICE, CAROL])
            .await
            .expect("group roster succeeds after repin");
        assert!(recovered.excluded.is_empty());
        assert_eq!(recovered.roster.len(), 3);
    });
}
