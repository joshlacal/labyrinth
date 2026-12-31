//! Deterministic `k = 2` recent-sender witness sampling (`Spec §7.3`, `OQ-8`).
//!
//! For an application message at `seq`:
//! - Candidate set = distinct sender DIDs of the 64 application entries strictly
//!   preceding `seq`, excluding the message's own sender.
//! - Each candidate is scored by `SHA256(conversationId || seq_be || candidateDid)`.
//! - The 2 candidates with the lowest SHA-256 scores write witness copies.
//! - A device that has not observed the full 64-entry lookback window (and did not
//!   observe from channel start) abstains.

use std::collections::BTreeSet;

use sha2::{Digest as _, Sha256};

use super::{
    CHANNEL_WITNESS_COUNT, CHANNEL_WITNESS_LOOKBACK_ENTRIES, parse_conversation_id_bytes16,
    validate_did,
};
use crate::{Error, Result};

/// Observed lookback window of application entries strictly preceding a message at `seq`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessLookbackWindow<'a> {
    /// Sender DIDs of observed application entries strictly preceding `seq` (oldest to newest).
    /// When more than 64 entries are provided, only the trailing 64 entries are considered.
    pub preceding_app_senders: &'a [&'a str],
    /// `true` iff the local device observed every application entry from the start of the
    /// channel/generation (so having `< 64` entries means fewer than 64 exist rather than a
    /// truncated recent-joiner window).
    pub observed_from_channel_start: bool,
}

/// Outcome of deterministic `k = 2` witness selection (`Spec §7.3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WitnessSelection {
    /// Device has not observed the full 64-entry window (e.g. recent joiner) and MUST abstain.
    Abstain,
    /// Deterministically selected witness DIDs (0, 1, or 2 entries, sorted ascending by score).
    Selected(Vec<String>),
}

/// Compute the deterministic witness ranking hash:
/// `SHA256(UTF8(conversationId) || seq.to_be_bytes() || UTF8(candidateDid))` (`Spec §7.3`).
///
/// Matches Wave 2's fixed-width `conversationId || u64_be || identifier` hash convention.
pub fn witness_score(conversation_id: &str, seq: u64, candidate_did: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(conversation_id.as_bytes());
    hasher.update(seq.to_be_bytes());
    hasher.update(candidate_did.as_bytes());
    hasher.finalize().into()
}

/// Deterministically select up to `k = 2` witness DIDs for the application message at `seq`
/// sent by `message_sender_did` (`Spec §7.3`).
pub fn select_channel_witnesses(
    conversation_id: &str,
    seq: u64,
    message_sender_did: &str,
    window: &WitnessLookbackWindow<'_>,
) -> Result<WitnessSelection> {
    let _ = parse_conversation_id_bytes16(conversation_id)?;
    if seq == 0 {
        return Err(Error::Malformed("witness selection seq must be >= 1"));
    }
    validate_did(message_sender_did, "witness message_sender_did invalid")?;

    if !window.observed_from_channel_start
        && window.preceding_app_senders.len() < CHANNEL_WITNESS_LOOKBACK_ENTRIES
    {
        return Ok(WitnessSelection::Abstain);
    }

    let len = window.preceding_app_senders.len();
    let tail = if len > CHANNEL_WITNESS_LOOKBACK_ENTRIES {
        &window.preceding_app_senders[len - CHANNEL_WITNESS_LOOKBACK_ENTRIES..]
    } else {
        window.preceding_app_senders
    };

    let mut distinct: BTreeSet<&str> = BTreeSet::new();
    for &did in tail {
        if did == message_sender_did {
            continue;
        }
        validate_did(did, "witness candidate DID invalid")?;
        distinct.insert(did);
    }

    let mut scored: Vec<([u8; 32], &str)> = distinct
        .into_iter()
        .map(|did| (witness_score(conversation_id, seq, did), did))
        .collect();
    scored.sort_unstable();
    let selected = scored
        .into_iter()
        .take(CHANNEL_WITNESS_COUNT)
        .map(|(_, did)| did.to_owned())
        .collect();
    Ok(WitnessSelection::Selected(selected))
}

/// Convenience check: returns `true` iff `local_did` is selected to write a witness copy for
/// the application message at `seq`. Returns `false` when abstaining or when `local_did` is
/// the message's own sender.
pub fn should_device_witness(
    local_did: &str,
    conversation_id: &str,
    seq: u64,
    message_sender_did: &str,
    window: &WitnessLookbackWindow<'_>,
) -> Result<bool> {
    validate_did(local_did, "witness local_did invalid")?;
    if local_did == message_sender_did {
        return Ok(false);
    }
    match select_channel_witnesses(conversation_id, seq, message_sender_did, window)? {
        WitnessSelection::Abstain => Ok(false),
        WitnessSelection::Selected(dids) => Ok(dids.iter().any(|d| d == local_did)),
    }
}
