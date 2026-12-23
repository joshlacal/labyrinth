//! Regression for the two deployed LBYS v4 layouts. Before CB-44 the
//! per-thread MEK map immediately followed the owner-state floors.
#[path = "support/net.rs"]
mod net;

use futures::executor::block_on;
use labyrinth::client::{Labyrinth, StateSink};
use labyrinth::store::memory::MemoryBackend;
use net::*;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

struct Checkpoints {
    compat: bool,
    states: Arc<Mutex<Vec<Zeroizing<Vec<u8>>>>>,
}

impl StateSink for Checkpoints {
    fn requires_v4_with_bindings(&self) -> bool {
        self.compat
    }

    fn save_state(&self, bytes: &[u8]) -> labyrinth::Result<()> {
        self.states
            .lock()
            .unwrap()
            .push(Zeroizing::new(bytes.to_vec()));
        Ok(())
    }
}

fn restore(bytes: &[u8], net: &MemoryBackend, clock: &TestClock) -> labyrinth::Result<Labyrinth> {
    block_on(Labyrinth::from_state(
        bytes,
        A,
        Box::new(signer(1)),
        backends(net, clock, A),
    ))
}

#[test]
fn every_checkpoint_uses_the_attached_vault_format() {
    for compat in [false, true] {
        let net = MemoryBackend::new();
        let clock = TestClock::default();
        let states = Arc::new(Mutex::new(Vec::new()));
        let mut alice = init(&net, &clock, A, 1).with_state_sink(Box::new(Checkpoints {
            compat,
            states: Arc::clone(&states),
        }));
        for joined_seq in [1, 2] {
            alice
                .register_member_device_binding(
                    T,
                    labyrinth_protocol::MemberDeviceKeyBinding {
                        account_did: A.to_owned(),
                        device_id: "local".to_owned(),
                        signing_public_key: tpub(1),
                        joined_seq,
                        removed_seq: Some(joined_seq + 1),
                    },
                )
                .unwrap();
            let saved = states.lock().unwrap();
            assert_eq!(saved.len(), joined_seq as usize);
            let bytes = saved.last().unwrap();
            assert_eq!(bytes[4], if compat { 4 } else { 5 });
            assert!(*bytes == alice.export_state().unwrap());
            let resumed = restore(bytes, &net, &clock).unwrap();
            assert_eq!(
                resumed.export_thread_bindings(T),
                alice.export_thread_bindings(T)
            );
            assert_eq!(resumed.export_state().unwrap()[4], 5);
        }
    }
}

#[test]
fn pre_binding_v4_resumes_the_existing_device() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let alice = init(&net, &clock, A, 1);
    let current = alice.export_state().unwrap();
    let mut legacy = current.clone();
    legacy[4] = 4;
    assert!(alice.export_state_v4_with_bindings().unwrap() == legacy);
    let checkpoint = restore(&legacy, &net, &clock).unwrap();
    assert!(checkpoint.export_state_v4_with_bindings().unwrap() == legacy);
    // Fresh client: all three maps are empty. The legacy writer emitted
    // only the final count. The remainder must round-trip byte-for-byte.
    assert!(legacy.ends_with(&[0; 12]));
    let n = legacy.len();
    legacy.truncate(n - 8);
    let restored = restore(&legacy, &net, &clock).unwrap();
    assert!(restored.export_state().unwrap() == current);
}

#[test]
fn pre_binding_v4_retains_nonempty_mek_cache_and_transport_checks() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let mut alice = init(&net, &clock, A, 1);
    let _bob = init(&net, &clock, B, 2);
    let roster = block_on(alice.resolve_roster(&[A, B])).unwrap();
    block_on(alice.archive_outgoing(T, &roster, "m1", 10, b"first")).unwrap();
    block_on(alice.flush()).unwrap();
    assert!(!alice.cached_meks(T).is_empty());
    let current = alice.export_state().unwrap();
    let mut legacy = current.clone();
    legacy[4] = 4;
    assert!(alice.export_state_v4_with_bindings().unwrap() == legacy);
    let checkpoint = restore(&legacy, &net, &clock).unwrap();
    assert!(checkpoint.export_state_v4_with_bindings().unwrap() == legacy);
    // Locate the two empty bindings tables before the sole MEK thread.
    let mut pattern = vec![0; 8];
    pattern.extend_from_slice(&1u32.to_be_bytes());
    pattern.extend_from_slice(&(T.len() as u16).to_be_bytes());
    pattern.extend_from_slice(T.as_bytes());
    let offset = legacy
        .windows(pattern.len())
        .position(|w| w == pattern)
        .unwrap();
    legacy.drain(offset..offset + 8);
    assert!(
        block_on(Labyrinth::from_state(
            &legacy,
            A,
            Box::new(signer(2)),
            backends(&net, &clock, A)
        ))
        .is_err()
    );
    let restored = restore(&legacy, &net, &clock).unwrap();
    assert!(restored.export_state().unwrap() == current);
    legacy.pop();
    assert!(restore(&legacy, &net, &clock).is_err());
}

#[test]
fn binding_v4_keeps_offline_member_proof() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let mut alice = init(&net, &clock, A, 1);
    alice
        .register_member_device_binding(
            T,
            labyrinth_protocol::MemberDeviceKeyBinding {
                account_did: A.to_owned(),
                device_id: "local".to_owned(),
                signing_public_key: tpub(1),
                joined_seq: 1,
                removed_seq: Some(3),
            },
        )
        .unwrap();
    let current = alice.export_state().unwrap();
    let mut legacy = current.clone();
    legacy[4] = 4;
    assert!(alice.export_state_v4_with_bindings().unwrap() == legacy);
    let checkpoint = restore(&legacy, &net, &clock).unwrap();
    assert!(checkpoint.export_state_v4_with_bindings().unwrap() == legacy);
    let restored = restore(&legacy, &net, &clock).unwrap();
    assert!(restored.export_state().unwrap() == current);
    legacy.push(0);
    assert!(restore(&legacy, &net, &clock).is_err());
}

#[test]
fn version_five_never_reinterprets_a_damaged_suffix_as_legacy() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let alice = init(&net, &clock, A, 1);
    let mut current = alice.export_state().unwrap();
    assert!(current.starts_with(b"LBYS\x05"));
    for removed in [1, 4, 8, 12] {
        assert!(restore(&current[..current.len() - removed], &net, &clock).is_err());
    }
    for version in [0, 1, 2, 3, 6] {
        current[4] = version;
        assert!(
            matches!(restore(&current, &net, &clock), Err(labyrinth::Error::Unsupported(v)) if v == version)
        );
    }
}
