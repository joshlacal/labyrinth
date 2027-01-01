//! The Space mailbox store against a real atproto PDS from the upstream
//! `permissioned-data-alpha` branch (1f510f8e). Runs only when
//! `LABYRINTH_SPACE_PDS` names the session file written by
//! `scripts/space-pds/start.mjs`. Explicitly ignored without a live test run.

#![cfg(not(target_arch = "wasm32"))]

use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::store::MailboxStore;

#[path = "support/live_space.rs"]
mod live_space;

#[test]
#[ignore = "requires an explicitly provisioned local PDS and LABYRINTH_SPACE_PDS session file"]
fn lifecycle_on_a_live_space_pds() {
    let session = live_space::session("LABYRINTH_SPACE_PDS")
        .expect("LABYRINTH_SPACE_PDS must name the local test session file");
    live_space::lifecycle(&session, std::convert::identity, |_, as_bob, dev| {
        assert!(block_on(as_bob.list_devices()).unwrap().is_empty());
        assert_eq!(
            block_on(as_bob.create_device(dev)).unwrap_err(),
            Error::Forbidden
        );
    });
}
