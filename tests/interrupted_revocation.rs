//! A revocation that stops between the local decision and the new epoch, and
//! what happens to the recovery methods it replaces.

#[path = "support/net.rs"]
mod net;
#[path = "support/shares.rs"]
mod shares;

use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::client::Labyrinth;
use labyrinth::recovery_share::RecoveryShares;
use labyrinth::store::MailboxStore as _;
use labyrinth::store::memory::MemoryBackend;
use labyrinth::virtual_device::Mechanism;

use net::{A, TestClock, backends, init, signer, tpub};
use shares::MemoryShares;

struct Setup {
    net: MemoryBackend,
    clock: TestClock,
    store: MemoryShares,
    phone: Labyrinth,
    lost: Labyrinth,
    code: String,
    vdevice_id: [u8; 16],
}

/// A phone, a lost tablet and one version-3 recovery code.
fn setup() -> Setup {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let store = MemoryShares::new(A);
    let mut phone = init(&net, &clock, A, 1);
    phone.set_recovery_shares(Some(RecoveryShares::read_write(store.boxed())));
    let code = block_on(phone.create_recovery_code(Mechanism::Code)).unwrap();
    let lost = restore(&net, &clock, &store, code.code.as_str(), 2).unwrap();
    block_on(phone.sync_epochs()).unwrap();
    Setup {
        net,
        clock,
        store,
        phone,
        lost,
        code: code.code.as_str().to_owned(),
        vdevice_id: code.vdevice_id,
    }
}

fn restore(
    net: &MemoryBackend,
    clock: &TestClock,
    store: &MemoryShares,
    code: &str,
    seed: u8,
) -> labyrinth::Result<Labyrinth> {
    net.register_chat_device(A, tpub(seed));
    block_on(Labyrinth::restore_with_recovery_code_shared(
        A,
        code,
        Box::new(signer(seed)),
        backends(net, clock, A),
        Some(RecoveryShares::read_write(store.boxed())),
    ))
    .map(|(client, _)| client)
}

/// The app restarts: only the exported state survives.
fn reopen(s: &Setup) -> Labyrinth {
    let saved = s.phone.export_state().unwrap();
    let mut phone = block_on(Labyrinth::from_state(
        &saved,
        A,
        Box::new(signer(1)),
        backends(&s.net, &s.clock, A),
    ))
    .unwrap();
    phone.set_recovery_shares(Some(RecoveryShares::read_write(s.store.boxed())));
    phone
}

#[test]
fn an_interrupted_revocation_survives_a_restart_and_can_be_finished() {
    let mut s = setup();
    let lost = s.lost.device_public().device_key_pub;
    // Minting the replacement share fails after the decision was saved.
    s.store.fail_put(true);
    assert!(block_on(s.phone.revoke_device(&lost)).is_err());
    s.store.fail_put(false);

    let mut phone = reopen(&s);
    assert_eq!(
        phone.pending_revocation_devices().collect::<Vec<_>>(),
        [lost]
    );
    // The strict sync still refuses an epoch that lists the revoked device.
    assert!(matches!(
        block_on(phone.sync_epochs()),
        Err(Error::EpochSquatted { .. })
    ));
    block_on(phone.sync_epochs_for_archive()).unwrap();

    // The replaced code is still the way in while no new epoch exists.
    assert!(s.store.contains(&s.vdevice_id));
    let report = block_on(phone.finish_pending_revocations())
        .unwrap()
        .expect("the revocation was unfinished");
    assert!(report.rekeyed_recovery.is_some());
    assert_eq!(phone.pending_revocation_devices().count(), 0);
    assert!(
        block_on(phone.finish_pending_revocations())
            .unwrap()
            .is_none()
    );
    assert!(!s.store.contains(&s.vdevice_id));
    block_on(phone.sync_epochs()).unwrap();
    assert_eq!(
        block_on(s.lost.sync_epochs()).unwrap_err(),
        Error::NotEpochMember
    );
}

#[test]
fn the_replaced_code_works_until_the_new_epoch_exists() {
    let mut s = setup();
    let lost = s.lost.device_public().device_key_pub;
    s.store.fail_put(true);
    assert!(block_on(s.phone.revoke_device(&lost)).is_err());
    s.store.fail_put(false);
    restore(&s.net, &s.clock, &s.store, &s.code, 3).unwrap();
}

/// A restore with the old code rotates the lost device out but keeps the code.
/// The revocation is not done until the code is replaced too.
#[test]
fn a_restore_with_the_old_code_does_not_complete_the_revocation() {
    for synced_first in [false, true] {
        let mut s = setup();
        let lost = s.lost.device_public().device_key_pub;
        s.store.fail_put(true);
        assert!(block_on(s.phone.revoke_device(&lost)).is_err());
        s.store.fail_put(false);
        let mut other = restore(&s.net, &s.clock, &s.store, &s.code, 3).unwrap();

        if synced_first {
            // Neither syncing nor restarting forgets the obligation.
            block_on(s.phone.sync_epochs_for_archive()).unwrap();
            block_on(s.phone.sync_epochs()).unwrap();
        }
        let mut phone = reopen(&s);
        let report = block_on(phone.finish_pending_revocations())
            .unwrap()
            .expect("the old code still has to be replaced");
        let code = report.rekeyed_recovery.expect("replacement code");
        assert_eq!(phone.pending_revocation_devices().count(), 0);
        assert!(!s.store.contains(&s.vdevice_id));
        assert!(restore(&s.net, &s.clock, &s.store, &s.code, 4).is_err());
        block_on(other.sync_epochs()).unwrap();
        restore(&s.net, &s.clock, &s.store, code.code.as_str(), 5).unwrap();
        block_on(phone.sync_epochs()).unwrap();
        assert!(
            block_on(phone.finish_pending_revocations())
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn a_plain_rotation_replaces_the_code_while_a_revocation_is_pending() {
    let mut s = setup();
    let lost = s.lost.device_public().device_key_pub;
    s.store.fail_put(true);
    assert!(block_on(s.phone.revoke_device(&lost)).is_err());
    s.store.fail_put(false);
    restore(&s.net, &s.clock, &s.store, &s.code, 3).unwrap();
    block_on(s.phone.sync_epochs_for_archive()).unwrap();
    let report = block_on(s.phone.rotate_epoch()).unwrap();
    assert!(report.rekeyed_recovery.is_some());
    assert!(restore(&s.net, &s.clock, &s.store, &s.code, 4).is_err());
}

#[test]
fn a_share_that_outlives_the_rotation_is_deleted_later() {
    let mut s = setup();
    let lost = s.lost.device_public().device_key_pub;
    s.store.fail_delete(true);
    let report = block_on(s.phone.revoke_device(&lost)).unwrap();
    s.store.fail_delete(false);
    let replacement = report.rekeyed_recovery.expect("replacement code");

    // The share is still there, and so is the bundle that says so.
    assert!(s.store.contains(&s.vdevice_id));
    let bundle = |id: &[u8; 16]| block_on(s.net.mailbox(A).get_virtual_device(id)).unwrap();
    assert!(bundle(&s.vdevice_id).is_some());
    assert!(restore(&s.net, &s.clock, &s.store, &s.code, 3).is_err());

    // Without a share store the bundle must stay: it is the only reminder.
    let mut phone = reopen(&s);
    phone.set_recovery_shares(None);
    assert_eq!(
        block_on(phone.finish_revoked_recovery_deletions()),
        Err(Error::RecoveryShareUnavailable)
    );
    assert!(bundle(&s.vdevice_id).is_some());

    // After a restart, only the replaced method goes.
    let phone = reopen(&s);
    assert_eq!(block_on(phone.finish_revoked_recovery_deletions()), Ok(1));
    assert!(!s.store.contains(&s.vdevice_id));
    assert!(bundle(&s.vdevice_id).is_none());
    assert!(s.store.contains(&replacement.vdevice_id));
    assert!(bundle(&replacement.vdevice_id).is_some());
    assert_eq!(block_on(phone.finish_revoked_recovery_deletions()), Ok(0));
}
