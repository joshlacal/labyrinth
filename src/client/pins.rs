//! Peer epoch pinning ([CB-29]).
//!
//! A sender addresses MEKs to each roster member's *latest* epoch, as the
//! [`crate::store::MailboxDirectory`] reports it. The production
//! [`super::CompositeDirectory`] accepts a first-contact head only when PDS
//! and mls-ds independently return the same signed chain. A stale or missing
//! one-source result therefore fails closed with [`Error::DirectoryFork`] or
//! [`Error::DirectoryIncomplete`].
//!
//! Pins deliberately remain per physical device: they are local rollback
//! floors, not account-synchronized trust that another device can overwrite.
//! A restored device has no inherited peer pins, so its first contact repeats
//! the two-source agreement check before creating its own pin. After that the
//! client pins, per DID it addresses, the newest `(seq, head)` it accepted:
//!
//! - an offered epoch older than the pin, or with the pinned `seq` but a
//!   different head, fails with [`Error::EpochRollback`];
//! - a newer epoch is accepted only through a verified `prev_sig` chain
//!   from the pinned head, fetching every intermediate epoch from the
//!   directory ([`crate::store::MailboxDirectory::epoch`]).
//!
//! A peer that legitimately resets its mailbox (account purge, then a new
//! genesis) fails the pin forever with [`Error::EpochRollback`]. The way
//! out is user-confirmed, like a Signal safety-number change:
//! [`Labyrinth::propose_repin`] verifies the new chain from its genesis
//! (attested by a verified chat device of the DID, allowing a previously
//! revoked genesis device when a newer epoch is attested by a *current* chat
//! device) and shows the old and new safety numbers; [`Labyrinth::repin_peer`]
//! replaces the pin only with the head the user confirmed.

use super::Labyrinth;
use crate::async_util::{DEFAULT_CONCURRENCY, map_bounded_all};
use crate::mailbox::EpochPublic;
use crate::sign::XVerifyingKey;
use crate::store::VouchAt;
use crate::{Error, Result};

/// The most epochs a client walks to advance one pin. A legitimate account
/// rotates only on revocation; a longer gap is treated as an attack on the
/// client's time rather than walked.
pub const MAX_PIN_ADVANCE: u64 = 4096;

/// The newest epoch of a peer this client has accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerPin {
    pub seq: u64,
    pub head: [u8; 32],
    /// That epoch's mailbox signing key: it signs the next epoch's `prev_sig`.
    pub sig_key: XVerifyingKey,
}

impl PeerPin {
    pub fn of(e: &EpochPublic) -> Self {
        Self {
            seq: e.seq,
            head: e.head,
            sig_key: e.keys.sig,
        }
    }
}

impl Labyrinth {
    /// The pinned epoch of `did`, if this client has addressed it.
    pub fn peer_pin(&self, did: &str) -> Option<&PeerPin> {
        self.pins.get(did)
    }

    /// Checks `epoch` (already verified and attested for `did`) against the
    /// pin for `did` and advances the pin. See the module docs.
    pub(super) async fn pin_peer(&mut self, did: &str, epoch: &EpochPublic) -> Result<()> {
        let Some(pin) = self.pins.get(did).cloned() else {
            self.pins.insert(did.to_owned(), PeerPin::of(epoch));
            return Ok(());
        };
        let rollback = Error::EpochRollback {
            pinned: pin.seq,
            offered: epoch.seq,
        };
        if epoch.seq < pin.seq || (epoch.seq == pin.seq && epoch.head != pin.head) {
            return Err(rollback);
        }
        if epoch.seq == pin.seq {
            return Ok(());
        }
        if epoch.is_genesis() {
            return Err(rollback);
        }
        if let Some((headers, _)) = self.b.directory.epoch_chain(did).await?
            && let Some(first) = headers.first()
            && first.is_genesis()
            && (first.seq > pin.seq || (first.seq == pin.seq && first.head != pin.head))
        {
            return Err(rollback);
        }
        if epoch.seq - pin.seq > MAX_PIN_ADVANCE {
            return Err(Error::Malformed("peer epoch chain gap too long"));
        }
        let seqs: Vec<u64> = (pin.seq + 1..epoch.seq).collect();
        let dir = self.b.directory.as_ref();
        let fetched: Vec<Result<EpochPublic>> =
            map_bounded_all(seqs, DEFAULT_CONCURRENCY, |seq| async move {
                dir.epoch(did, seq)
                    .await?
                    .ok_or(Error::NotFound("intermediate peer epoch"))
            })
            .await;
        // If the peer reset its mailbox on a directory without `epoch_chain`,
        // pre-reset epochs below the restarted genesis may have been purged.
        // Detect a verified restarted genesis chain walking backward from
        // `epoch` before surfacing operational errors on purged lower slots.
        if fetched
            .iter()
            .any(|res| matches!(res, Ok(e) if e.is_genesis()))
        {
            let mut next = epoch;
            for (prev_seq, res) in (pin.seq + 1..epoch.seq).rev().zip(fetched.iter().rev()) {
                let Ok(prev) = res else {
                    break;
                };
                if prev.seq != prev_seq
                    || prev.verify(did, None).is_err()
                    || next
                        .verify_link(prev.seq, &prev.head, &prev.keys.sig)
                        .is_err()
                {
                    break;
                }
                if prev.is_genesis() {
                    return Err(rollback);
                }
                next = prev;
            }
        }
        let pin_seq = pin.seq;
        let mut prev = pin;
        for (seq, res) in (pin_seq + 1..epoch.seq).zip(fetched) {
            let e = res?;
            if e.seq != seq {
                return Err(Error::Malformed("directory epoch under the wrong number"));
            }
            e.verify(did, None)?;
            if e.is_genesis() {
                return Err(rollback);
            }
            if seq == pin_seq + 1 {
                if e.verify_link(prev.seq, &prev.head, &prev.sig_key).is_err() {
                    return Err(rollback);
                }
            } else {
                e.verify_link(prev.seq, &prev.head, &prev.sig_key)?;
            }
            prev = PeerPin::of(&e);
        }
        if epoch.seq == pin_seq + 1 {
            if epoch
                .verify_link(prev.seq, &prev.head, &prev.sig_key)
                .is_err()
            {
                return Err(rollback);
            }
        } else {
            epoch.verify_link(prev.seq, &prev.head, &prev.sig_key)?;
        }
        self.pins.insert(did.to_owned(), PeerPin::of(epoch));
        Ok(())
    }
}

/// A peer's new epoch chain, verified and waiting for the user to accept
/// the safety-number change ([`Labyrinth::repin_peer`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepinProposal {
    pub did: String,
    /// The pinned epoch it replaces (`None` if the peer was never pinned).
    pub pinned_seq: Option<u64>,
    /// The safety number with the pinned head (`None` if never pinned).
    pub old_safety_number: Option<String>,
    /// The peer's latest epoch on the new chain.
    pub offered_seq: u64,
    pub offered_head: [u8; 32],
    /// The safety number with the new head: show it, and the change.
    pub new_safety_number: String,
}

impl Labyrinth {
    /// `did`'s latest published epoch, verified as a chain from its own
    /// genesis (epoch 0 or a post-purge restarted genesis): when `latest` is
    /// itself genesis it must be attested by a *current* chat device of `did`
    /// ([CB-18]); when `latest.seq > genesis.seq`, `genesis` may be attested
    /// by any historically verified chat device (`Active` or `Revoked`), every
    /// link must verify, and `latest` must be attested by a *current* device.
    async fn verified_fresh_chain(&self, did: &str) -> Result<EpochPublic> {
        let latest = self
            .b
            .directory
            .latest(did)
            .await?
            .ok_or(Error::NotFound("peer epoch"))?;
        if latest.is_genesis() {
            latest.verify(did, None)?;
            self.check_attested(did, &latest, VouchAt::Current).await?;
            return Ok(latest);
        }
        let start_seq = if let Some((headers, _)) = self.b.directory.epoch_chain(did).await?
            && let Some(first) = headers.first()
            && first.is_genesis()
        {
            first.seq
        } else {
            // PDS-only directories without an epoch_chain start from epoch 0,
            // or walk backward until the restarted genesis.
            let mut root = 0u64;
            let mut cursor = latest.seq;
            while cursor > 0 {
                if latest.seq - cursor >= MAX_PIN_ADVANCE {
                    return Err(Error::Malformed("peer epoch chain gap too long"));
                }
                let prev_seq = cursor - 1;
                if let Some(prev) = self.b.directory.epoch(did, prev_seq).await? {
                    if prev.seq != prev_seq {
                        return Err(Error::Malformed("directory epoch under the wrong number"));
                    }
                    if prev.is_genesis() {
                        root = prev_seq;
                        break;
                    }
                    cursor = prev_seq;
                } else {
                    return Err(Error::NotFound("peer genesis epoch"));
                }
            }
            root
        };
        if latest.seq < start_seq || latest.seq - start_seq > MAX_PIN_ADVANCE {
            return Err(Error::Malformed("peer epoch chain gap too long"));
        }
        let genesis = self
            .b
            .directory
            .epoch(did, start_seq)
            .await?
            .ok_or(Error::NotFound("peer genesis epoch"))?;
        if genesis.seq != start_seq || !genesis.is_genesis() {
            return Err(Error::Malformed("directory epoch under the wrong number"));
        }
        genesis.verify(did, None)?;
        self.check_attested_by_verified_device(did, &genesis)
            .await?;
        let mut prev = PeerPin::of(&genesis);
        for seq in start_seq + 1..=latest.seq {
            let e = if seq == latest.seq {
                latest.clone()
            } else {
                self.b
                    .directory
                    .epoch(did, seq)
                    .await?
                    .ok_or(Error::NotFound("intermediate peer epoch"))?
            };
            if e.seq != seq {
                return Err(Error::Malformed("directory epoch under the wrong number"));
            }
            e.verify(did, None)?;
            e.verify_link(prev.seq, &prev.head, &prev.sig_key)?;
            prev = PeerPin::of(&e);
        }
        if prev.head != latest.head {
            return Err(Error::Malformed(
                "peer chain does not end at its latest epoch",
            ));
        }
        self.check_attested(did, &latest, VouchAt::Current).await?;
        Ok(latest)
    }

    /// Verifies `did`'s current chain from its genesis (see
    /// [`repin_peer`](Self::repin_peer)) and returns the safety-number
    /// change to show the user. Syncs own epochs first; mutates no peer pins.
    pub async fn propose_repin(&mut self, did: &str) -> Result<RepinProposal> {
        let me = self.own_latest_checked().await?.head;
        let latest = self.verified_fresh_chain(did).await?;
        let pin = self.pins.get(did);
        Ok(RepinProposal {
            did: did.to_owned(),
            pinned_seq: pin.map(|p| p.seq),
            old_safety_number: pin
                .map(|p| crate::fingerprint::safety_number((&self.did, &me), (did, &p.head))),
            offered_seq: latest.seq,
            offered_head: latest.head,
            new_safety_number: crate::fingerprint::safety_number(
                (&self.did, &me),
                (did, &latest.head),
            ),
        })
    }

    /// User-confirmed re-pin after a peer reset its mailbox: re-verifies
    /// the chain as [`propose_repin`](Self::propose_repin) does and
    /// replaces the pin, but only if its latest head is still
    /// `confirmed_head` (the one whose safety number the user accepted);
    /// otherwise [`Error::Conflict`] and nothing changes.
    pub async fn repin_peer(&mut self, did: &str, confirmed_head: &[u8; 32]) -> Result<PeerPin> {
        self.own_latest_checked().await?;
        let latest = self.verified_fresh_chain(did).await?;
        if latest.head != *confirmed_head {
            return Err(Error::Conflict);
        }
        let pin = PeerPin::of(&latest);
        self.pins.insert(did.to_owned(), pin.clone());
        self.checkpoint_state()?;
        Ok(pin)
    }
}

impl Labyrinth {
    /// This account's current fingerprint ([CB-41]): 30 digits over the
    /// newest epoch head this device reached.
    pub fn own_fingerprint(&self) -> Result<String> {
        let head = self.latest_public()?.head;
        Ok(crate::fingerprint::account_digits(&self.did, &head))
    }

    /// The 60-digit safety number between this account's current head and
    /// the head this client pinned for `did` ([CB-29]); both people should
    /// see the same number. [`crate::Error::NotFound`] until `did` was addressed.
    pub fn safety_number_with(&self, did: &str) -> Result<String> {
        let pin = self
            .pins
            .get(did)
            .ok_or(crate::Error::NotFound("peer pin"))?;
        let head = self.latest_public()?.head;
        Ok(crate::fingerprint::safety_number(
            (&self.did, &head),
            (did, &pin.head),
        ))
    }
}
