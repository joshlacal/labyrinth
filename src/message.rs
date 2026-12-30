//! Message encryption (SPEC §7.1–7.2, paper p.37–39 and p.51–52).
//!
//! - **Owner mode**: the mailbox owner encrypts under a key derived from its
//!   epoch root. We write cipher version 5 ([CB-37]: version 3's key, an
//!   AAD that also binds `messageId` and `timestamp`, and a content-kind
//!   byte so delete-for-me tombstones look like messages to the server).
//!   Versions 0, 2, 3 and 4 decrypt too.
//! - **Sender mode** (v1.1): any participant encrypts under a shared [`Mek`]
//!   and signs the ciphertext with its chat transport key ([CB-3]).
//!
//! All plaintexts are PADMÉ-padded ([CB-7]).

use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::aead::{self, Suite};
use crate::encoding::{MINOS_SALT, fmt_u64_stack, hex_to_slice, kdf32, push_hex, sha256};
use crate::mek::Mek;
use crate::padding::{pad_slices, unpad_vec};
use crate::sign::{TransportSigner, verify_transport};
use crate::{Error, Result};

/// Cipher version written by [`seal_owner`] ([CB-37]).
pub const OWNER_VERSION: u8 = 5;

/// Sender cipher envelope version 6: `AES-256-DNDK-GCM` with canonical
/// MLS-transcript-bound AAD (`Workstream D §1b`).
pub const CIPHER_VERSION_SENDER_MLS_BOUND: u8 = 6;

/// Domain separator appended between the base v2 sender AAD and canonical
/// DAG-CBOR [`MlsTranscriptBinding`] bytes in v6 sender ciphertexts.
pub const PARTRIDGE_MLS_AAD_DOMAIN_V1: &[u8] = b"\x00PARTRIDGE-MLS-AAD-V1\x00";

/// v5 content kind: an archived message frame.
pub(crate) const KIND_FRAME: u8 = 0x00;
/// v5 content kind: a delete-for-me tombstone ([CB-38]).
pub(crate) const KIND_TOMBSTONE: u8 = 0x01;
/// v5 content kind: an `I13` receipt-committed frame (`[frame_nonce: 32B || frame]`).
pub(crate) const KIND_COMMITTED_FRAME: u8 = 0x02;
/// v5 content kind: an attributed frame (`[u16 sender_len || sender_did || frame]`)
/// preserving authenticated sender attribution across `[CB-22]` leave and kick fallbacks.
pub(crate) const KIND_ATTRIBUTED_FRAME: u8 = 0x03;
/// v5 content kind: an encrypted `I13` control-seq marker (`P2-6`).
pub(crate) const KIND_CONTROL_MARKER: u8 = 0x04;

/// Domain-separated 16-byte magic prefix inside a sender `SealedMessage` AEAD
/// plaintext identifying an encrypted [`ControlSeqMarker`] (v1). Starts with
/// NUL so it cannot collide with UTF-8 / JSON MLS application frames.
pub const CONTROL_SEQ_MARKER_MAGIC_V1: &[u8; 16] = b"\x00CBCTRLSEQMK\x00\x01\x00\x00";

/// Canonical non-application `blue.catbird.chat.defs#*` entry kinds permitted
/// inside an encrypted [`ControlSeqMarker`]. Application entry kinds and
/// unrecognized values are strictly rejected.
pub const ALLOWED_CONTROL_ENTRY_KINDS: &[&str] = &[
    "blue.catbird.chat.defs#commitEntry",
    "blue.catbird.chat.defs#policyEntry",
    "blue.catbird.chat.defs#metadataEntry",
    "blue.catbird.chat.defs#creationEntry",
    "blue.catbird.chat.defs#participantAcceptanceEntry",
    "blue.catbird.chat.defs#conversationCloseEntry",
    "blue.catbird.chat.defs#resetRequestEntry",
    "blue.catbird.chat.defs#resetActivationEntry",
    "blue.catbird.chat.defs#leafRecoveryFulfillmentEntry",
    "blue.catbird.chat.defs#leaveRequestEntry",
    "blue.catbird.chat.defs#zeroLeafLeaveEntry",
    "blue.catbird.chat.defs#leaveCancellationEntry",
    "blue.catbird.chat.defs#leaveCommitFulfillmentEntry",
    "blue.catbird.chat.defs#inviteLinkCreatedEntry",
    "blue.catbird.chat.defs#inviteLinkRevokedEntry",
    "blue.catbird.chat.defs#inviteLinkRedemptionEntry",
    "blue.catbird.chat.defs#joinRequestApprovedEntry",
    "blue.catbird.chat.defs#directRequestEntry",
    "blue.catbird.chat.defs#directRequestAcceptanceEntry",
];

/// Returns `true` iff `entry_kind` is a canonical non-application control entry kind.
pub fn is_valid_control_entry_kind(entry_kind: &str) -> bool {
    ALLOWED_CONTROL_ENTRY_KINDS.contains(&entry_kind)
}

/// Compact, encrypted control-entry sequence marker (`P2-6`, `I13`).
///
/// Stored inside existing MEK-encrypted sender batches (`SealedMessage`) or
/// owner-encrypted v5 batches (`OwnerMessage`, `KIND_CONTROL_MARKER = 0x04`)
/// so gap detection distinguishes genuine application-message censorship from
/// Commit, Reset, and other control-entry sequence slots without altering any
/// ATProto Space lexicon schema.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct ControlSeqMarker {
    pub seq: u64,
    pub entry_kind: String,
    pub generation: u64,
    pub epoch: u64,
    pub sequencer_receipt: labyrinth_protocol::receipt::SignedSequencerReceipt,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlSeqMarkerWire {
    v: u8,
    seq: u64,
    entry_kind: String,
    generation: u64,
    epoch: u64,
    sequencer_did: String,
    conversation_id: String,
    group_id: crate::records::Bytes,
    sender_device_did_url: String,
    entry_id: String,
    archive_commitment: crate::records::Bytes,
    issued_at_ms: i64,
    key_id: String,
    signature: crate::records::Bytes,
}

impl ControlSeqMarker {
    /// Validate structural, non-application, and coordinate consistency invariants
    /// for `thread_id`. Does NOT verify the ES256 signature (callers verify via
    /// the thread's `#mls-receipt-N` authority).
    pub fn validate(&self, thread_id: &str) -> Result<()> {
        if !is_valid_control_entry_kind(&self.entry_kind) {
            return Err(Error::Malformed("control marker entry_kind invalid"));
        }
        self.sequencer_receipt
            .payload
            .validate_structure()
            .map_err(|_| Error::Malformed("control marker receipt structure"))?;
        let p = &self.sequencer_receipt.payload;
        if p.conversation_id != thread_id {
            return Err(Error::ReceiptCommitmentMismatch);
        }
        if self.seq == 0 || p.seq != self.seq {
            return Err(Error::ReceiptCommitmentMismatch);
        }
        if p.epoch != self.epoch {
            return Err(Error::ReceiptCommitmentMismatch);
        }
        if p.entry_id.is_empty()
            || p.entry_id.len() > 128
            || p.entry_id
                .chars()
                .any(|c| c.is_control() || c == ';' || c == ':')
        {
            return Err(Error::Malformed("control marker entry_id invalid"));
        }
        let _ = u64::try_from(p.issued_at_ms)
            .map_err(|_| Error::Malformed("negative control marker issued_at_ms"))?;
        Ok(())
    }

    /// Deterministic outer `message_id` bound into the AEAD AAD.
    pub fn canonical_message_id(&self) -> String {
        format!(
            "ctrl-{}-{}",
            self.seq, self.sequencer_receipt.payload.entry_id
        )
    }

    /// Canonical outer `timestamp` derived from the signed receipt's `issued_at_ms`.
    pub fn timestamp_ms(&self) -> u64 {
        u64::try_from(self.sequencer_receipt.payload.issued_at_ms).unwrap_or(0)
    }

    /// Encode this marker as compact canonical DAG-CBOR bytes (version 1).
    pub fn encode_bytes(&self) -> Result<Vec<u8>> {
        let p = &self.sequencer_receipt.payload;
        let wire = ControlSeqMarkerWire {
            v: 1,
            seq: self.seq,
            entry_kind: self.entry_kind.clone(),
            generation: self.generation,
            epoch: self.epoch,
            sequencer_did: p.sequencer_did.clone(),
            conversation_id: p.conversation_id.clone(),
            group_id: crate::records::Bytes::from_slice(&p.group_id),
            sender_device_did_url: p.sender_device_did_url.clone(),
            entry_id: p.entry_id.clone(),
            archive_commitment: crate::records::Bytes::from_slice(&p.archive_commitment),
            issued_at_ms: p.issued_at_ms,
            key_id: self.sequencer_receipt.key_id.clone(),
            signature: crate::records::Bytes::from_slice(&self.sequencer_receipt.signature),
        };
        serde_ipld_dagcbor::to_vec(&wire)
            .map_err(|_| Error::Malformed("control marker DAG-CBOR encode"))
    }

    /// Decode a version-1 compact DAG-CBOR control-seq marker.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self> {
        let wire: ControlSeqMarkerWire = serde_ipld_dagcbor::from_slice(bytes)
            .map_err(|_| Error::Malformed("control marker DAG-CBOR decode"))?;
        if wire.v != 1 {
            return Err(Error::Unsupported(wire.v));
        }
        let group_id = wire
            .group_id
            .array::<32>("control marker group_id length")?
            .to_vec();
        let archive_commitment = wire
            .archive_commitment
            .array::<32>("control marker archive_commitment length")?;
        let signature = wire
            .signature
            .array::<64>("control marker signature length")?;
        Ok(Self {
            seq: wire.seq,
            entry_kind: wire.entry_kind,
            generation: wire.generation,
            epoch: wire.epoch,
            sequencer_receipt: labyrinth_protocol::receipt::SignedSequencerReceipt {
                payload: labyrinth_protocol::receipt::SequencerReceiptPayload {
                    sequencer_did: wire.sequencer_did,
                    conversation_id: wire.conversation_id,
                    group_id,
                    epoch: wire.epoch,
                    sender_device_did_url: wire.sender_device_did_url,
                    entry_id: wire.entry_id,
                    archive_commitment,
                    seq: wire.seq,
                    issued_at_ms: wire.issued_at_ms,
                },
                key_id: wire.key_id,
                signature,
            },
        })
    }
}

/// Original sender's device-key attestation for an archived frame.
///
/// This is retained beside the sequencer receipt, never included in the
/// blinded commitment that it signs.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OriginalSenderArchiveAttestation {
    pub sender_did: String,
    pub sender_device_id: String,
    pub sender_transport_public_key: [u8; 32],
    pub signature: [u8; 64],
}

impl OriginalSenderArchiveAttestation {
    pub fn sign(
        sender_did: String,
        sender_device_id: String,
        thread_id: &str,
        message_id: &str,
        archive_commitment: &[u8; 32],
        signer: &dyn TransportSigner,
    ) -> Self {
        let pk = signer.transport_public_key();
        let transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
            &sender_did,
            &sender_device_id,
            &pk,
            thread_id,
            message_id,
            archive_commitment,
        );
        let sig = signer.sign_transport(&transcript);
        Self {
            sender_did,
            sender_device_id,
            sender_transport_public_key: pk,
            signature: sig,
        }
    }

    pub fn verify(
        &self,
        thread_id: &str,
        message_id: &str,
        archive_commitment: &[u8; 32],
    ) -> Result<()> {
        if self.sender_did.is_empty() || self.sender_device_id.is_empty() {
            return Err(Error::Malformed("original sender archive identity"));
        }
        let transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
            &self.sender_did,
            &self.sender_device_id,
            &self.sender_transport_public_key,
            thread_id,
            message_id,
            archive_commitment,
        );
        verify_transport(
            &self.sender_transport_public_key,
            &transcript,
            &self.signature,
        )
    }
}

/// Sequencer receipt carried alongside a sealed or owner-archived item (`I13`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ArchivedReceipt {
    pub signed: labyrinth_protocol::receipt::SignedSequencerReceipt,
    pub generation: u64,
    pub original_sender_attestation: OriginalSenderArchiveAttestation,
}

impl ArchivedReceipt {
    pub fn new(
        signed: labyrinth_protocol::receipt::SignedSequencerReceipt,
        original_sender_attestation: OriginalSenderArchiveAttestation,
    ) -> Self {
        Self {
            signed,
            generation: 0,
            original_sender_attestation,
        }
    }
}

/// What an owner record holds once opened.
#[derive(Clone, PartialEq, Eq)]
pub enum OwnerContent {
    /// An archived message frame.
    Frame(Vec<u8>),
    /// An archived message frame with authenticated sender DID preserved inside
    /// `epoch_root`-bound v5 ciphertext (`[CB-22]`, `[CB-37]`).
    AttributedFrame { sender_did: String, frame: Vec<u8> },
    /// An `I13` receipt-committed message frame with its 32-byte `frame_nonce`
    /// kept strictly inside ciphertext.
    CommittedFrame {
        frame_nonce: [u8; 32],
        frame: Vec<u8>,
    },
    /// A delete-for-me tombstone ([CB-38], v5 only): hide the message with
    /// this record's `messageId` on every device of the account; only the
    /// copies from `author` when it is set.
    Tombstone { author: Option<String> },
    /// An encrypted `I13` control-seq marker (`P2-6`, v5 only): records a
    /// verified Commit, Reset, or control entry sequence slot without appearing
    /// as a displayable chat message.
    ControlMarker(Box<ControlSeqMarker>),
}

impl core::fmt::Debug for OwnerContent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Frame(frame) => f
                .debug_tuple("Frame")
                .field(&format_args!("<redacted {}B>", frame.len()))
                .finish(),
            Self::AttributedFrame { sender_did, frame } => f
                .debug_struct("AttributedFrame")
                .field("sender_did", sender_did)
                .field("frame", &format_args!("<redacted {}B>", frame.len()))
                .finish(),
            Self::CommittedFrame { frame, .. } => f
                .debug_struct("CommittedFrame")
                .field("frame_nonce", &"<redacted>")
                .field("frame", &format_args!("<redacted {}B>", frame.len()))
                .finish(),
            Self::Tombstone { author } => {
                f.debug_struct("Tombstone").field("author", author).finish()
            }
            Self::ControlMarker(marker) => f
                .debug_struct("ControlMarker")
                .field("seq", &marker.seq)
                .field("entry_kind", &marker.entry_kind)
                .field("generation", &marker.generation)
                .field("epoch", &marker.epoch)
                .finish(),
        }
    }
}

/// One owner-encrypted message (`defs#ownerMessage`).
///
/// `thread_id`, `epoch_seq` and `version` are always authenticated (they
/// feed the key or AAD). `message_id` and `timestamp` are authenticated
/// only from version 5 on ([CB-37]); in versions 0–4 they are not, as in
/// the paper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerMessage {
    pub thread_id: String,
    pub message_id: String,
    pub seq: Option<u64>,
    pub timestamp: u64,
    pub epoch_seq: u64,
    pub version: u8,
    pub encrypted: Vec<u8>,
    pub sequencer_receipt: Option<ArchivedReceipt>,
}

/// Owner message key for cipher `version` (p.37–38, p.51–52). Version 1 and
/// anything above 5 are rejected.
pub fn owner_message_key_versioned(
    version: u8,
    root: &[u8; 32],
    seq: u64,
    thread_id: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let thread = thread_id.as_bytes();
    let mut seq_buf = [0u8; 20];
    let seq_bytes = fmt_u64_stack(seq, &mut seq_buf);
    let key = match version {
        0 => {
            const P: &[u8] = b"message_key_in_epoch_";
            let mut info = [0u8; P.len() + 20];
            info[..P.len()].copy_from_slice(P);
            info[P.len()..P.len() + seq_bytes.len()].copy_from_slice(seq_bytes);
            kdf32(root, Some(thread), &info[..P.len() + seq_bytes.len()])
        }
        2 => {
            const P: &[u8] = b"message_key_in_epoch_";
            const S: &[u8] = b"cipher_version_2";
            let mut info = [0u8; P.len() + 20 + S.len()];
            let mut off = 0;
            info[off..off + P.len()].copy_from_slice(P);
            off += P.len();
            info[off..off + seq_bytes.len()].copy_from_slice(seq_bytes);
            off += seq_bytes.len();
            info[off..off + S.len()].copy_from_slice(S);
            off += S.len();
            kdf32(root, Some(thread), &info[..off])
        }
        3..=5 => {
            const P: &[u8] = b"message_key_in_epoch_";
            const M: &[u8] = b"_cipher_version_";
            const T: &[u8] = b"_thread_";
            let total = P.len() + seq_bytes.len() + M.len() + 1 + T.len() + thread.len();
            if total <= 256 {
                let mut info = [0u8; 256];
                let mut off = 0;
                info[off..off + P.len()].copy_from_slice(P);
                off += P.len();
                info[off..off + seq_bytes.len()].copy_from_slice(seq_bytes);
                off += seq_bytes.len();
                info[off..off + M.len()].copy_from_slice(M);
                off += M.len();
                info[off] = b'0' + version;
                off += 1;
                info[off..off + T.len()].copy_from_slice(T);
                off += T.len();
                info[off..off + thread.len()].copy_from_slice(thread);
                kdf32(root, None, &info[..total])
            } else {
                kdf32(
                    root,
                    None,
                    format!(
                        "message_key_in_epoch_{seq}_cipher_version_{version}_thread_{thread_id}"
                    )
                    .as_bytes(),
                )
            }
        }
        other => return Err(Error::Unsupported(other)),
    };
    Ok(Zeroizing::new(key))
}

/// Cipher version 3 owner message key (the paper's v1.0 writer).
pub fn owner_message_key(root: &[u8; 32], seq: u64, thread_id: &str) -> Zeroizing<[u8; 32]> {
    owner_message_key_versioned(3, root, seq, thread_id).expect("version 3 is supported")
}

/// Owner-message AAD: version 5 binds message id and timestamp; committed
/// owner records additionally bind the complete retained receipt. Successful
/// owner decryption therefore authenticates its sequencer authority.
pub(crate) fn owner_aad(
    version: u8,
    thread_id: &str,
    message_id: &str,
    timestamp: u64,
    receipt: Option<&ArchivedReceipt>,
) -> Result<Vec<u8>> {
    let extra = if receipt.is_some() { 640 } else { 0 };
    let mut aad = if version >= 5 {
        let mut ts_buf = [0u8; 20];
        let ts_bytes = fmt_u64_stack(timestamp, &mut ts_buf);
        const P: &[u8] = b"catbird.labyrinth.owner_message_v5:message_id=";
        const M: &[u8] = b";thread_id=";
        const S: &[u8] = b";timestamp=";
        let mut out = Vec::with_capacity(
            P.len()
                + message_id.len()
                + M.len()
                + thread_id.len() * 2
                + S.len()
                + ts_bytes.len()
                + extra,
        );
        out.extend_from_slice(P);
        out.extend_from_slice(message_id.as_bytes());
        out.extend_from_slice(M);
        push_hex(&mut out, thread_id.as_bytes());
        out.extend_from_slice(S);
        out.extend_from_slice(ts_bytes);
        out
    } else {
        const P: &[u8] = b"message_thread_";
        let mut out = Vec::with_capacity(P.len() + thread_id.len() + extra);
        out.extend_from_slice(P);
        out.extend_from_slice(thread_id.as_bytes());
        out
    };
    if let Some(receipt) = receipt {
        aad.extend_from_slice(b"\0catbird.labyrinth.owner_receipt_v1\0");
        serde_ipld_dagcbor::to_writer(
            &mut aad,
            &crate::records::defs::SequencerReceiptDef::from_archived(receipt),
        )
        .map_err(|_| Error::Malformed("owner receipt DAG-CBOR"))?;
    }
    Ok(aad)
}

#[allow(clippy::too_many_arguments)]
fn seal_owner_parts(
    epoch_root: &[u8; 32],
    epoch_seq: u64,
    thread_id: &str,
    message_id: &str,
    seq: Option<u64>,
    timestamp: u64,
    parts: &[&[u8]],
    sequencer_receipt: Option<ArchivedReceipt>,
) -> Result<OwnerMessage> {
    let key = owner_message_key_versioned(OWNER_VERSION, epoch_root, epoch_seq, thread_id)?;
    let aad = owner_aad(
        OWNER_VERSION,
        thread_id,
        message_id,
        timestamp,
        sequencer_receipt.as_ref(),
    )?;
    let padded = Zeroizing::new(pad_slices(parts));
    Ok(OwnerMessage {
        thread_id: thread_id.to_owned(),
        message_id: message_id.to_owned(),
        seq,
        timestamp,
        epoch_seq,
        version: OWNER_VERSION,
        encrypted: aead::seal(&key, &aad, &padded)?,
        sequencer_receipt,
    })
}

#[allow(clippy::too_many_arguments)]
fn seal_owner_kind(
    epoch_root: &[u8; 32],
    epoch_seq: u64,
    thread_id: &str,
    message_id: &str,
    seq: Option<u64>,
    timestamp: u64,
    kind: u8,
    body: &[u8],
    sequencer_receipt: Option<ArchivedReceipt>,
) -> Result<OwnerMessage> {
    let kind_slice = [kind];
    seal_owner_parts(
        epoch_root,
        epoch_seq,
        thread_id,
        message_id,
        seq,
        timestamp,
        &[&kind_slice, body],
        sequencer_receipt,
    )
}

/// Encrypt `data` as an owner message in epoch `epoch_seq` (cipher
/// version 5, [CB-37]).
pub fn seal_owner(
    epoch_root: &[u8; 32],
    epoch_seq: u64,
    thread_id: &str,
    message_id: &str,
    timestamp: u64,
    data: &[u8],
) -> Result<OwnerMessage> {
    seal_owner_kind(
        epoch_root, epoch_seq, thread_id, message_id, None, timestamp, KIND_FRAME, data, None,
    )
}

/// Encrypt `data` as an owner message with authenticated `sender_did` preserved
/// inside `v5` ciphertext (`[CB-22]`, `[CB-37]`).
pub fn seal_owner_attributed(
    epoch_root: &[u8; 32],
    epoch_seq: u64,
    thread_id: &str,
    message_id: &str,
    timestamp: u64,
    sender_did: &str,
    data: &[u8],
) -> Result<OwnerMessage> {
    let trimmed = sender_did.trim();
    if trimmed.is_empty() || !trimmed.starts_with("did:") || trimmed.len() > 2048 {
        return Err(Error::Malformed("owner attributed sender_did invalid"));
    }
    let sender_len = u16::try_from(trimmed.len())
        .map_err(|_| Error::Malformed("owner attributed sender_did too long"))?;
    let kind_slice = [KIND_ATTRIBUTED_FRAME];
    let len_bytes = sender_len.to_be_bytes();
    seal_owner_parts(
        epoch_root,
        epoch_seq,
        thread_id,
        message_id,
        None,
        timestamp,
        &[&kind_slice, &len_bytes, trimmed.as_bytes(), data],
        None,
    )
}

/// Encrypt an `I13` receipt-committed frame (`[frame_nonce || payload_bytes]`)
/// as an owner message in epoch `epoch_seq`.
#[allow(clippy::too_many_arguments)]
pub fn seal_owner_committed(
    epoch_root: &[u8; 32],
    epoch_seq: u64,
    thread_id: &str,
    message_id: &str,
    timestamp: u64,
    frame_nonce: &[u8; 32],
    payload_bytes: &[u8],
    receipt: &ArchivedReceipt,
) -> Result<OwnerMessage> {
    let kind_slice = [KIND_COMMITTED_FRAME];
    seal_owner_parts(
        epoch_root,
        epoch_seq,
        thread_id,
        message_id,
        Some(receipt.signed.payload.seq),
        timestamp,
        &[&kind_slice, frame_nonce.as_slice(), payload_bytes],
        Some(receipt.clone()),
    )
}

/// A delete-for-me tombstone ([CB-38]) for message `message_id` (whose
/// timestamp is `timestamp`, so time-range reads see the tombstone with
/// its target), optionally only for copies from `author`. Padded like a
/// message, so the store cannot tell the two apart.
pub fn seal_owner_tombstone(
    epoch_root: &[u8; 32],
    epoch_seq: u64,
    thread_id: &str,
    message_id: &str,
    timestamp: u64,
    author: Option<&str>,
) -> Result<OwnerMessage> {
    let body = author.unwrap_or("").as_bytes();
    seal_owner_kind(
        epoch_root,
        epoch_seq,
        thread_id,
        message_id,
        None,
        timestamp,
        KIND_TOMBSTONE,
        body,
        None,
    )
}

/// Encrypt an `I13` [`ControlSeqMarker`] as an owner v5 record (`KIND_CONTROL_MARKER = 0x04`).
pub fn seal_owner_control_marker(
    epoch_root: &[u8; 32],
    epoch_seq: u64,
    thread_id: &str,
    marker: &ControlSeqMarker,
) -> Result<OwnerMessage> {
    marker.validate(thread_id)?;
    let encoded = marker.encode_bytes()?;
    seal_owner_kind(
        epoch_root,
        epoch_seq,
        thread_id,
        &marker.canonical_message_id(),
        Some(marker.seq),
        marker.timestamp_ms(),
        KIND_CONTROL_MARKER,
        &encoded,
        None,
    )
}

/// Test-only helper that seals an unvalidated [`ControlSeqMarker`] into an owner v5 record
/// so reader-side rejection of forged/application markers can be verified end-to-end.
#[doc(hidden)]
pub fn seal_owner_control_marker_unchecked_for_test(
    epoch_root: &[u8; 32],
    epoch_seq: u64,
    thread_id: &str,
    marker: &ControlSeqMarker,
) -> Result<OwnerMessage> {
    let encoded = marker.encode_bytes()?;
    seal_owner_kind(
        epoch_root,
        epoch_seq,
        thread_id,
        &marker.canonical_message_id(),
        Some(marker.seq),
        marker.timestamp_ms(),
        KIND_CONTROL_MARKER,
        &encoded,
        None,
    )
}

/// Decrypt an owner record; `epoch_root` is the root of `msg.epoch_seq`.
pub fn open_owner_content(epoch_root: &[u8; 32], msg: &OwnerMessage) -> Result<OwnerContent> {
    let key = owner_message_key_versioned(msg.version, epoch_root, msg.epoch_seq, &msg.thread_id)?;
    let aad = owner_aad(
        msg.version,
        &msg.thread_id,
        &msg.message_id,
        msg.timestamp,
        msg.sequencer_receipt.as_ref(),
    )?;
    let decrypted = if msg.version >= 5 {
        aead::decrypt_suite(Suite::DndkGcm, &key, &aad, &msg.encrypted)?
    } else {
        aead::decrypt(&key, &aad, &msg.encrypted)?
    };
    let content = unpad_vec(decrypted)?;
    if msg.version < 5 {
        return Ok(OwnerContent::Frame(content));
    }
    decode_owner_v5_content(content, msg.sequencer_receipt.is_some())
}

pub(crate) fn decode_owner_v5_content(
    mut content: Vec<u8>,
    has_receipt: bool,
) -> Result<OwnerContent> {
    let Some(&kind) = content.first() else {
        return Err(Error::Malformed("owner v5 content is empty"));
    };
    let body = &content[1..];
    match kind {
        KIND_FRAME => {
            content.copy_within(1.., 0);
            content.pop();
            Ok(OwnerContent::Frame(content))
        }
        KIND_ATTRIBUTED_FRAME => {
            let (len_bytes, rest) = body
                .split_first_chunk::<2>()
                .ok_or(Error::Malformed("owner attributed frame truncated"))?;
            let sender_len = u16::from_be_bytes(*len_bytes) as usize;
            if sender_len == 0 || sender_len > 2048 || rest.len() < sender_len {
                return Err(Error::Malformed(
                    "owner attributed sender_did length invalid",
                ));
            }
            let (did_bytes, frame) = rest.split_at(sender_len);
            let sender_did = core::str::from_utf8(did_bytes)
                .map_err(|_| Error::Malformed("owner attributed sender_did is not UTF-8"))?;
            if !sender_did.starts_with("did:") {
                return Err(Error::Malformed(
                    "owner attributed sender_did must start with did:",
                ));
            }
            Ok(OwnerContent::AttributedFrame {
                sender_did: sender_did.to_owned(),
                frame: frame.to_vec(),
            })
        }
        KIND_COMMITTED_FRAME => {
            if !has_receipt {
                return Err(Error::ReceiptCommitmentMismatch);
            }
            let (nonce, _) = body
                .split_first_chunk::<32>()
                .ok_or(Error::ReceiptCommitmentMismatch)?;
            let frame_nonce = *nonce;
            content.copy_within(33.., 0);
            content.truncate(content.len() - 33);
            Ok(OwnerContent::CommittedFrame {
                frame_nonce,
                frame: content,
            })
        }
        KIND_TOMBSTONE => {
            let author = String::from_utf8(body.to_vec())
                .map_err(|_| Error::Malformed("tombstone author is not UTF-8"))?;
            Ok(OwnerContent::Tombstone {
                author: (!author.is_empty()).then_some(author),
            })
        }
        KIND_CONTROL_MARKER => {
            if has_receipt {
                return Err(Error::ReceiptCommitmentMismatch);
            }
            let marker = ControlSeqMarker::decode_bytes(body)?;
            Ok(OwnerContent::ControlMarker(Box::new(marker)))
        }
        other => Err(Error::Unsupported(other)),
    }
}

/// Decrypt an owner message frame; a tombstone or control marker fails with
/// [`Error::Malformed`] (use [`open_owner_content`] to read those).
pub fn open_owner(epoch_root: &[u8; 32], msg: &OwnerMessage) -> Result<Vec<u8>> {
    match open_owner_content(epoch_root, msg)? {
        OwnerContent::Frame(f) | OwnerContent::AttributedFrame { frame: f, .. } => {
            if msg.sequencer_receipt.is_some() {
                return Err(Error::ReceiptCommitmentMismatch);
            }
            Ok(f)
        }
        OwnerContent::CommittedFrame { frame_nonce, frame } => {
            if let Some(r) = &msg.sequencer_receipt {
                labyrinth_protocol::verify_archived_item_commitment(
                    &r.signed,
                    &frame_nonce,
                    &frame,
                )
                .map_err(|_| Error::ReceiptCommitmentMismatch)?;
            }
            Ok(frame)
        }
        OwnerContent::Tombstone { .. } => Err(Error::Malformed("owner record is a tombstone")),
        OwnerContent::ControlMarker(_) => Err(Error::Malformed("owner record is a control marker")),
    }
}

/// Canonical MLS-transcript binding carried in version-6 (`CIPHER_VERSION_SENDER_MLS_BOUND`)
/// `AES-256-DNDK-GCM` sender ciphertexts (`Workstream D §1b`).
///
/// Authenticated both in the outer Ed25519 signature and in the v6 DNDK-GCM AAD:
/// `base_sender_aad || b"\x00PARTRIDGE-MLS-AAD-V1\x00" || canonical_dag_cbor(&binding)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsTranscriptBinding {
    pub space_uri: String,
    #[serde(with = "serde_bytes")]
    pub mls_group_id: Vec<u8>,
    pub mls_epoch: u64,
    pub sender_did: String,
    #[serde(with = "serde_bytes")]
    pub sender_leaf_ed25519: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub sequencer_receipt_hash: [u8; 32],
}

/// Compute `SHA-256(canonical_signing_bytes(receipt))` bound into
/// [`MlsTranscriptBinding::sequencer_receipt_hash`].
pub fn sequencer_receipt_hash(
    receipt: &labyrinth_protocol::receipt::SignedSequencerReceipt,
) -> [u8; 32] {
    sha256(&receipt.payload.canonical_signing_bytes(&receipt.key_id))
}

impl MlsTranscriptBinding {
    /// Construct a canonical [`MlsTranscriptBinding`] from `space_uri` and an
    /// [`ArchivedReceipt`] (binding its exact group ID, epoch, sender DID,
    /// sender Ed25519 leaf key, and `SHA-256(canonical_signing_bytes)`).
    pub fn from_receipt(space_uri: impl Into<String>, receipt: &ArchivedReceipt) -> Result<Self> {
        let (receipt_sender_did, receipt_device_id) = receipt
            .signed
            .payload
            .split_sender_device()
            .map_err(|_| Error::Malformed("invalid senderDevice in receipt"))?;
        if receipt.original_sender_attestation.sender_did != receipt_sender_did
            || receipt.original_sender_attestation.sender_device_id != receipt_device_id
        {
            return Err(Error::ReceiptCommitmentMismatch);
        }
        let binding = Self {
            space_uri: space_uri.into(),
            mls_group_id: receipt.signed.payload.group_id.clone(),
            mls_epoch: receipt.signed.payload.epoch,
            sender_did: receipt_sender_did.to_owned(),
            sender_leaf_ed25519: receipt
                .original_sender_attestation
                .sender_transport_public_key,
            sequencer_receipt_hash: sequencer_receipt_hash(&receipt.signed),
        };
        binding.validate()?;
        Ok(binding)
    }

    /// Structural bounds check before sealing or accepting a decoded binding.
    pub fn validate(&self) -> Result<()> {
        if self.space_uri.is_empty() || self.space_uri.len() > 512 {
            return Err(Error::Malformed("mls binding space_uri invalid"));
        }
        if self.mls_group_id.is_empty() || self.mls_group_id.len() > 128 {
            return Err(Error::Malformed("mls binding mls_group_id invalid"));
        }
        if self.sender_did.is_empty()
            || !self.sender_did.starts_with("did:")
            || self.sender_did.contains('#')
            || self.sender_did.len() > 512
        {
            return Err(Error::Malformed("mls binding sender_did invalid"));
        }
        Ok(())
    }

    /// Serialize to canonical deterministic DAG-CBOR bytes.
    pub fn canonical_cbor(&self) -> Result<Vec<u8>> {
        self.validate()?;
        serde_ipld_dagcbor::to_vec(self)
            .map_err(|_| Error::Malformed("mls binding DAG-CBOR encode"))
    }

    /// Decode and verify that `bytes` is exact canonical DAG-CBOR (rejecting
    /// non-canonical encodings, unknown fields, and trailing bytes).
    pub fn decode_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        let binding: Self = serde_ipld_dagcbor::from_slice(bytes)
            .map_err(|_| Error::Malformed("mls binding DAG-CBOR decode"))?;
        binding.validate()?;
        let reencoded = binding.canonical_cbor()?;
        if reencoded.as_slice() != bytes {
            return Err(Error::Malformed("non-canonical mls binding DAG-CBOR"));
        }
        Ok(binding)
    }

    /// Verify all six fields against `receipt` (`I13` sequencer receipt +
    /// original sender Ed25519 attestation) and optional known `expected_space_uri`.
    pub fn verify_against_receipt(
        &self,
        receipt: &ArchivedReceipt,
        expected_space_uri: Option<&str>,
    ) -> Result<()> {
        self.validate()?;
        if let Some(expected_uri) = expected_space_uri
            && self.space_uri != expected_uri
        {
            return Err(Error::ReceiptCommitmentMismatch);
        }
        let expected_hash = sequencer_receipt_hash(&receipt.signed);
        if !bool::from(self.sequencer_receipt_hash.ct_eq(&expected_hash)) {
            return Err(Error::ReceiptCommitmentMismatch);
        }
        if self.mls_group_id != receipt.signed.payload.group_id
            || self.mls_epoch != receipt.signed.payload.epoch
        {
            return Err(Error::ReceiptCommitmentMismatch);
        }
        let (receipt_sender_did, _) = receipt
            .signed
            .payload
            .split_sender_device()
            .map_err(|_| Error::Malformed("invalid senderDevice in receipt"))?;
        if self.sender_did != receipt_sender_did
            || self.sender_did != receipt.original_sender_attestation.sender_did
        {
            return Err(Error::ReceiptCommitmentMismatch);
        }
        if !bool::from(
            self.sender_leaf_ed25519.ct_eq(
                &receipt
                    .original_sender_attestation
                    .sender_transport_public_key,
            ),
        ) {
            return Err(Error::ReceiptCommitmentMismatch);
        }
        Ok(())
    }
}

/// Build the canonical v6 MLS-transcript-bound sender AAD:
/// `base_sender_aad || b"\x00PARTRIDGE-MLS-AAD-V1\x00" || canonical_dag_cbor(&binding)`.
pub fn mls_bound_sender_aad(
    mek_id: &[u8; 12],
    message_id: &str,
    sender_pk: &[u8; 32],
    thread_id: &str,
    ts: u64,
    binding: &MlsTranscriptBinding,
) -> Result<Vec<u8>> {
    let binding_cbor = binding.canonical_cbor()?;
    Ok(with_sender_aad(
        mek_id,
        message_id,
        sender_pk,
        thread_id,
        ts,
        |base| {
            let mut out = Vec::with_capacity(
                base.len() + PARTRIDGE_MLS_AAD_DOMAIN_V1.len() + binding_cbor.len(),
            );
            out.extend_from_slice(base);
            out.extend_from_slice(PARTRIDGE_MLS_AAD_DOMAIN_V1);
            out.extend_from_slice(&binding_cbor);
            out
        },
    ))
}

/// One sender-encrypted message (`defs#sealedMessage`). The thread id comes
/// from the enclosing `batch` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedMessage {
    pub message_id: String,
    pub seq: Option<u64>,
    pub timestamp: u64,
    pub mek_id: [u8; 12],
    pub sender_transport_pub: [u8; 32],
    /// `Ed25519 sig(64) || suite-tagged AEAD ciphertext` (v4/v5) or
    /// `Ed25519 sig(64) || 0x06 || u16_be(binding_len) || binding_cbor || suite-tagged AEAD ciphertext` (v6).
    pub signed_enc_message: Vec<u8>,
    pub sequencer_receipt: Option<ArchivedReceipt>,
}

const MESSAGE_SIG_PREFIX: &[u8] = b"minos.unstructured_signature.message:";

fn sender_message_key(
    mek: &Mek,
    thread_id: &str,
    message_id: &str,
    ts: u64,
) -> Zeroizing<[u8; 32]> {
    const P: &[u8] = b"minos.kdf.mek.single_message_key:;message_id=";
    const M: &[u8] = b";thread_id=";
    const S: &[u8] = b";timestamp=";
    let mut ts_buf = [0u8; 20];
    let ts_bytes = fmt_u64_stack(ts, &mut ts_buf);
    let total =
        P.len() + message_id.len() + M.len() + thread_id.len() * 2 + S.len() + ts_bytes.len();
    if total <= 384 {
        let mut info = [0u8; 384];
        let mut off = 0;
        info[off..off + P.len()].copy_from_slice(P);
        off += P.len();
        info[off..off + message_id.len()].copy_from_slice(message_id.as_bytes());
        off += message_id.len();
        info[off..off + M.len()].copy_from_slice(M);
        off += M.len();
        hex_to_slice(
            thread_id.as_bytes(),
            &mut info[off..off + thread_id.len() * 2],
        );
        off += thread_id.len() * 2;
        info[off..off + S.len()].copy_from_slice(S);
        off += S.len();
        info[off..off + ts_bytes.len()].copy_from_slice(ts_bytes);
        return Zeroizing::new(kdf32(mek.secret(), Some(&MINOS_SALT), &info[..total]));
    }
    let mut info = Vec::with_capacity(total);
    info.extend_from_slice(P);
    info.extend_from_slice(message_id.as_bytes());
    info.extend_from_slice(M);
    push_hex(&mut info, thread_id.as_bytes());
    info.extend_from_slice(S);
    info.extend_from_slice(ts_bytes);
    Zeroizing::new(kdf32(mek.secret(), Some(&MINOS_SALT), &info))
}

fn with_sender_aad<R>(
    mek_id: &[u8; 12],
    message_id: &str,
    sender_pk: &[u8; 32],
    thread_id: &str,
    ts: u64,
    f: impl FnOnce(&[u8]) -> R,
) -> R {
    const P: &[u8] = b"minos.symmetric_enc.message_v2:mek_id=";
    const M1: &[u8] = b";message_id=";
    const M2: &[u8] = b";sender_transport_pk=";
    const M3: &[u8] = b";thread_id=";
    const M4: &[u8] = b";timestamp=";
    let mut ts_buf = [0u8; 20];
    let ts_bytes = fmt_u64_stack(ts, &mut ts_buf);
    let total = P.len()
        + 24
        + M1.len()
        + message_id.len()
        + M2.len()
        + 64
        + M3.len()
        + thread_id.len() * 2
        + M4.len()
        + ts_bytes.len();
    if total <= 512 {
        let mut aad = [0u8; 512];
        let mut off = 0;
        aad[off..off + P.len()].copy_from_slice(P);
        off += P.len();
        hex_to_slice(mek_id, &mut aad[off..off + 24]);
        off += 24;
        aad[off..off + M1.len()].copy_from_slice(M1);
        off += M1.len();
        aad[off..off + message_id.len()].copy_from_slice(message_id.as_bytes());
        off += message_id.len();
        aad[off..off + M2.len()].copy_from_slice(M2);
        off += M2.len();
        hex_to_slice(sender_pk, &mut aad[off..off + 64]);
        off += 64;
        aad[off..off + M3.len()].copy_from_slice(M3);
        off += M3.len();
        hex_to_slice(
            thread_id.as_bytes(),
            &mut aad[off..off + thread_id.len() * 2],
        );
        off += thread_id.len() * 2;
        aad[off..off + M4.len()].copy_from_slice(M4);
        off += M4.len();
        aad[off..off + ts_bytes.len()].copy_from_slice(ts_bytes);
        f(&aad[..total])
    } else {
        let mut aad = Vec::with_capacity(total);
        aad.extend_from_slice(P);
        push_hex(&mut aad, mek_id);
        aad.extend_from_slice(M1);
        aad.extend_from_slice(message_id.as_bytes());
        aad.extend_from_slice(M2);
        push_hex(&mut aad, sender_pk);
        aad.extend_from_slice(M3);
        push_hex(&mut aad, thread_id.as_bytes());
        aad.extend_from_slice(M4);
        aad.extend_from_slice(ts_bytes);
        f(&aad)
    }
}

fn seal_sender_parts(
    mek: &Mek,
    thread_id: &str,
    message_id: &str,
    timestamp: u64,
    parts: &[&[u8]],
    transport: &dyn TransportSigner,
) -> Result<SealedMessage> {
    let sender_pk = transport.transport_public_key();
    let key = sender_message_key(mek, thread_id, message_id, timestamp);
    let padded = Zeroizing::new(pad_slices(parts));
    // Single allocation for `sig(64) || suite(1) || nonce(24) || ct || tag(16) || kc(32)`,
    // using the back of the 64-byte signature slot as temporary scratch for
    // `MESSAGE_SIG_PREFIX` (37 bytes) before overwriting with `sig`.
    let mut signed_enc_message = Vec::with_capacity(
        64 + 1
            + crate::aead::dndk_gcm::NONCE_LEN
            + padded.len()
            + crate::aead::dndk_gcm::TAG_LEN
            + crate::aead::dndk_gcm::KC_LEN,
    );
    signed_enc_message.resize(64, 0);
    with_sender_aad(
        mek.id(),
        message_id,
        &sender_pk,
        thread_id,
        timestamp,
        |aad| aead::seal_into(&mut signed_enc_message, &key, aad, &padded),
    )?;
    let sig_start = 64 - MESSAGE_SIG_PREFIX.len();
    signed_enc_message[sig_start..64].copy_from_slice(MESSAGE_SIG_PREFIX);
    let sig = transport.sign_transport(&signed_enc_message[sig_start..]);
    signed_enc_message[..64].copy_from_slice(&sig);
    Ok(SealedMessage {
        message_id: message_id.to_owned(),
        seq: None,
        timestamp,
        mek_id: *mek.id(),
        sender_transport_pub: sender_pk,
        signed_enc_message,
        sequencer_receipt: None,
    })
}

/// Encrypt and sign `data` under `mek` (p.39).
pub fn seal_sender(
    mek: &Mek,
    thread_id: &str,
    message_id: &str,
    timestamp: u64,
    data: &[u8],
    transport: &dyn TransportSigner,
) -> Result<SealedMessage> {
    seal_sender_parts(mek, thread_id, message_id, timestamp, &[data], transport)
}

/// Encrypt and sign `[frame_nonce: 32B || payload_bytes]` under `mek` with an
/// `I13` sequencer receipt attached (`frame_nonce` never leaves AEAD plaintext).
#[allow(clippy::too_many_arguments)]
pub fn seal_sender_committed(
    mek: &Mek,
    thread_id: &str,
    message_id: &str,
    timestamp: u64,
    frame_nonce: &[u8; 32],
    payload_bytes: &[u8],
    receipt: &ArchivedReceipt,
    transport: &dyn TransportSigner,
) -> Result<SealedMessage> {
    let mut sealed = seal_sender_parts(
        mek,
        thread_id,
        message_id,
        timestamp,
        &[frame_nonce.as_slice(), payload_bytes],
        transport,
    )?;
    sealed.seq = Some(receipt.signed.payload.seq);
    sealed.sequencer_receipt = Some(receipt.clone());
    Ok(sealed)
}

/// Encrypt and sign `[frame_nonce: 32B || payload_bytes]` under `mek` using
/// version-6 MLS-transcript-bound `AES-256-DNDK-GCM` (`CIPHER_VERSION_SENDER_MLS_BOUND = 6`,
/// Workstream D §1b).
///
/// The non-secret canonical DAG-CBOR [`MlsTranscriptBinding`] is embedded inside
/// `signed_enc_message` right after the 64-byte Ed25519 signature (`0x06 || u16_be(len) || cbor || ct`),
/// keeping the outer ATProto Space lexicon unchanged while authenticating all 6
/// MLS/Space/receipt fields in both the Ed25519 signature and DNDK-GCM AAD.
#[allow(clippy::too_many_arguments)]
pub fn seal_sender_mls_bound(
    mek: &Mek,
    thread_id: &str,
    message_id: &str,
    timestamp: u64,
    frame_nonce: &[u8; 32],
    payload_bytes: &[u8],
    receipt: &ArchivedReceipt,
    binding: &MlsTranscriptBinding,
    transport: &dyn TransportSigner,
) -> Result<SealedMessage> {
    binding.verify_against_receipt(receipt, None)?;
    let binding_cbor = binding.canonical_cbor()?;
    let binding_len = u16::try_from(binding_cbor.len())
        .map_err(|_| Error::Malformed("mls binding exceeds u16 length"))?;
    let sender_pk = transport.transport_public_key();
    let key = sender_message_key(mek, thread_id, message_id, timestamp);
    let aad = mls_bound_sender_aad(
        mek.id(),
        message_id,
        &sender_pk,
        thread_id,
        timestamp,
        binding,
    )?;
    let padded = Zeroizing::new(pad_slices(&[frame_nonce.as_slice(), payload_bytes]));
    let mut signed_enc_message = Vec::with_capacity(
        64 + 1
            + 2
            + binding_cbor.len()
            + 1
            + crate::aead::dndk_gcm::NONCE_LEN
            + padded.len()
            + crate::aead::dndk_gcm::TAG_LEN
            + crate::aead::dndk_gcm::KC_LEN,
    );
    signed_enc_message.resize(64, 0);
    signed_enc_message.push(CIPHER_VERSION_SENDER_MLS_BOUND);
    signed_enc_message.extend_from_slice(&binding_len.to_be_bytes());
    signed_enc_message.extend_from_slice(&binding_cbor);
    aead::seal_into(&mut signed_enc_message, &key, &aad, &padded)?;
    let sig_start = 64 - MESSAGE_SIG_PREFIX.len();
    signed_enc_message[sig_start..64].copy_from_slice(MESSAGE_SIG_PREFIX);
    let sig = transport.sign_transport(&signed_enc_message[sig_start..]);
    signed_enc_message[..64].copy_from_slice(&sig);
    Ok(SealedMessage {
        message_id: message_id.to_owned(),
        seq: Some(receipt.signed.payload.seq),
        timestamp,
        mek_id: *mek.id(),
        sender_transport_pub: sender_pk,
        signed_enc_message,
        sequencer_receipt: Some(receipt.clone()),
    })
}

/// What a receiptless outer [`SealedMessage`] holds once opened.
#[derive(Clone, PartialEq, Eq)]
pub enum SenderContent {
    /// Legacy uncommitted application frame bytes.
    Frame(Vec<u8>),
    /// An encrypted `I13` control-seq marker (`P2-6`) whose signed sequencer
    /// receipt is stored strictly inside MEK AEAD ciphertext.
    ControlMarker(Box<ControlSeqMarker>),
}

impl core::fmt::Debug for SenderContent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Frame(frame) => f
                .debug_tuple("Frame")
                .field(&format_args!("<redacted {}B>", frame.len()))
                .finish(),
            Self::ControlMarker(marker) => f
                .debug_struct("ControlMarker")
                .field("seq", &marker.seq)
                .field("entry_kind", &marker.entry_kind)
                .field("generation", &marker.generation)
                .field("epoch", &marker.epoch)
                .finish(),
        }
    }
}

/// Encrypt and sign an `I13` [`ControlSeqMarker`] under `mek` for storage inside
/// an existing `ConversationSpace` sender batch without altering its lexicon schema.
pub fn seal_sender_control_marker(
    mek: &Mek,
    thread_id: &str,
    marker: &ControlSeqMarker,
    transport: &dyn TransportSigner,
) -> Result<SealedMessage> {
    marker.validate(thread_id)?;
    let encoded = marker.encode_bytes()?;
    let mut sealed = seal_sender_parts(
        mek,
        thread_id,
        &marker.canonical_message_id(),
        marker.timestamp_ms(),
        &[CONTROL_SEQ_MARKER_MAGIC_V1.as_slice(), &encoded],
        transport,
    )?;
    sealed.seq = Some(marker.seq);
    sealed.sequencer_receipt = None;
    Ok(sealed)
}

/// Test-only helper that seals an unvalidated [`ControlSeqMarker`] into a sender
/// batch item so reader-side adversarial rejection can be verified end-to-end.
#[doc(hidden)]
pub fn seal_sender_control_marker_unchecked_for_test(
    mek: &Mek,
    thread_id: &str,
    marker: &ControlSeqMarker,
    transport: &dyn TransportSigner,
) -> Result<SealedMessage> {
    let encoded = marker.encode_bytes()?;
    let mut sealed = seal_sender_parts(
        mek,
        thread_id,
        &marker.canonical_message_id(),
        marker.timestamp_ms(),
        &[CONTROL_SEQ_MARKER_MAGIC_V1.as_slice(), &encoded],
        transport,
    )?;
    sealed.seq = Some(marker.seq);
    sealed.sequencer_receipt = None;
    Ok(sealed)
}

/// Verify and decrypt a sender item, classifying encrypted [`ControlSeqMarker`]
/// payloads separately from legacy raw application frames.
pub fn open_sender_content(
    sealed: &SealedMessage,
    thread_id: &str,
    mek: &Mek,
) -> Result<SenderContent> {
    let raw = open_sender(sealed, thread_id, mek)?;
    if let Some(body) = raw.strip_prefix(CONTROL_SEQ_MARKER_MAGIC_V1) {
        if sealed.sequencer_receipt.is_some() {
            return Err(Error::ReceiptCommitmentMismatch);
        }
        let marker = ControlSeqMarker::decode_bytes(body)?;
        return Ok(SenderContent::ControlMarker(Box::new(marker)));
    }
    Ok(SenderContent::Frame(raw))
}

/// Verify and decrypt a sender message (p.41), returning both the plaintext
/// bytes and (for version-6 MLS-bound items) the verified [`MlsTranscriptBinding`].
/// The caller must also check the sender key with [`verify_sender_device`].
pub fn open_sender_with_binding(
    sealed: &SealedMessage,
    thread_id: &str,
    mek: &Mek,
    expected_space_uri: Option<&str>,
) -> Result<(Vec<u8>, Option<MlsTranscriptBinding>)> {
    if sealed.mek_id != *mek.id() {
        return Err(Error::MekMismatch);
    }
    let (sig, body) = sealed
        .signed_enc_message
        .split_first_chunk::<64>()
        .ok_or(Error::Malformed("signed message shorter than signature"))?;
    let sig_msg_len = MESSAGE_SIG_PREFIX.len() + body.len();
    if sig_msg_len <= 2048 {
        let mut buf = [0u8; 2048];
        buf[..MESSAGE_SIG_PREFIX.len()].copy_from_slice(MESSAGE_SIG_PREFIX);
        buf[MESSAGE_SIG_PREFIX.len()..sig_msg_len].copy_from_slice(body);
        verify_transport(&sealed.sender_transport_pub, &buf[..sig_msg_len], sig)?;
    } else {
        verify_transport(
            &sealed.sender_transport_pub,
            &[MESSAGE_SIG_PREFIX, body].concat(),
            sig,
        )?;
    }
    let key = sender_message_key(mek, thread_id, &sealed.message_id, sealed.timestamp);
    if body.first() == Some(&CIPHER_VERSION_SENDER_MLS_BOUND) {
        if body.len() < 3 {
            return Err(Error::Malformed("v6 sender envelope truncated"));
        }
        let binding_len = u16::from_be_bytes([body[1], body[2]]) as usize;
        if binding_len == 0 || body.len() < 3 + binding_len {
            return Err(Error::Malformed("v6 mls binding length invalid"));
        }
        let binding_cbor = &body[3..3 + binding_len];
        let ct = &body[3 + binding_len..];
        let binding = MlsTranscriptBinding::decode_canonical_cbor(binding_cbor)?;
        let aad = mls_bound_sender_aad(
            &sealed.mek_id,
            &sealed.message_id,
            &sealed.sender_transport_pub,
            thread_id,
            sealed.timestamp,
            &binding,
        )?;
        let decrypted = aead::decrypt_suite(Suite::DndkGcm, &key, &aad, ct)?;
        let receipt = sealed
            .sequencer_receipt
            .as_ref()
            .ok_or(Error::ReceiptCommitmentMismatch)?;
        binding.verify_against_receipt(receipt, expected_space_uri)?;
        let pt = unpad_vec(decrypted)?;
        return Ok((pt, Some(binding)));
    }
    let decrypted = with_sender_aad(
        &sealed.mek_id,
        &sealed.message_id,
        &sealed.sender_transport_pub,
        thread_id,
        sealed.timestamp,
        |aad| aead::decrypt_suite(Suite::DndkGcm, &key, aad, body),
    )?;
    Ok((unpad_vec(decrypted)?, None))
}

/// Verify and decrypt a sender message (p.41). Supports both v4/v5 and v6
/// MLS-transcript-bound envelopes. The caller must also check the sender key
/// with [`verify_sender_device`].
pub fn open_sender(sealed: &SealedMessage, thread_id: &str, mek: &Mek) -> Result<Vec<u8>> {
    open_sender_with_binding(sealed, thread_id, mek, None).map(|(pt, _)| pt)
}

/// Verify and decrypt a committed sender message, splitting
/// `(frame_nonce, payload_bytes, mls_binding)` and checking `expected_space_uri`
/// when supplied on version-6 items.
pub fn open_sender_committed_with_binding(
    sealed: &SealedMessage,
    thread_id: &str,
    mek: &Mek,
    expected_space_uri: Option<&str>,
) -> Result<([u8; 32], Vec<u8>, Option<MlsTranscriptBinding>)> {
    let (mut raw, binding) = open_sender_with_binding(sealed, thread_id, mek, expected_space_uri)?;
    let (nonce, _) = raw
        .split_first_chunk::<32>()
        .ok_or(Error::ReceiptCommitmentMismatch)?;
    let frame_nonce = *nonce;
    raw.copy_within(32.., 0);
    raw.truncate(raw.len() - 32);
    Ok((frame_nonce, raw, binding))
}

/// Verify and decrypt a committed sender message, splitting `(frame_nonce, payload_bytes)`.
pub fn open_sender_committed(
    sealed: &SealedMessage,
    thread_id: &str,
    mek: &Mek,
) -> Result<([u8; 32], Vec<u8>)> {
    open_sender_committed_with_binding(sealed, thread_id, mek, None)
        .map(|(nonce, raw, _)| (nonce, raw))
}

/// Checks the sender's transport key is one of `allowed` — the caller's list
/// of the claimed sender's chat device keys in the MLS group ([CB-3]).
pub fn verify_sender_device(sealed: &SealedMessage, allowed: &[[u8; 32]]) -> Result<()> {
    if allowed.contains(&sealed.sender_transport_pub) {
        Ok(())
    } else {
        Err(Error::BadPublicKey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::minos_salt;
    use crate::padding::pad;

    fn sender_aad(
        mek_id: &[u8; 12],
        message_id: &str,
        sender_pk: &[u8; 32],
        thread_id: &str,
        ts: u64,
    ) -> Vec<u8> {
        with_sender_aad(mek_id, message_id, sender_pk, thread_id, ts, |a| a.to_vec())
    }

    #[test]
    fn owner_key_versions_follow_the_paper() {
        let root = [5u8; 32];
        let v3 = owner_message_key(&root, 7, "t");
        assert_eq!(
            *v3,
            kdf32(
                &root,
                None,
                b"message_key_in_epoch_7_cipher_version_3_thread_t"
            )
        );
        let v0 = owner_message_key_versioned(0, &root, 7, "t").unwrap();
        assert_eq!(*v0, kdf32(&root, Some(b"t"), b"message_key_in_epoch_7"));
        let v2 = owner_message_key_versioned(2, &root, 7, "t").unwrap();
        assert_eq!(
            *v2,
            kdf32(&root, Some(b"t"), b"message_key_in_epoch_7cipher_version_2")
        );
        let v4 = owner_message_key_versioned(4, &root, 7, "t").unwrap();
        assert_ne!(*v4, *v3);
        assert_eq!(
            owner_message_key_versioned(1, &root, 7, "t").unwrap_err(),
            Error::Unsupported(1)
        );
        let v5 = owner_message_key_versioned(5, &root, 7, "t").unwrap();
        assert_eq!(
            *v5,
            kdf32(
                &root,
                None,
                b"message_key_in_epoch_7_cipher_version_5_thread_t"
            )
        );
        assert!(owner_message_key_versioned(6, &root, 7, "t").is_err());
    }

    #[test]
    fn older_versions_decrypt() {
        let root = [6u8; 32];
        for v in [0u8, 2, 4] {
            let key = owner_message_key_versioned(v, &root, 2, "th").unwrap();
            let msg = OwnerMessage {
                thread_id: "th".into(),
                message_id: "m".into(),
                seq: None,
                timestamp: 1,
                epoch_seq: 2,
                version: v,
                encrypted: aead::seal(&key, b"message_thread_th", &pad(b"old")).unwrap(),
                sequencer_receipt: None,
            };
            assert_eq!(open_owner(&root, &msg).unwrap(), b"old");
            let mut v1 = msg.clone();
            v1.version = 1;
            assert_eq!(open_owner(&root, &v1), Err(Error::Unsupported(1)));
        }
    }

    #[test]
    fn v5_binds_message_id_timestamp_and_kind() {
        let root = [9u8; 32];
        let m = seal_owner(&root, 4, "th", "m1", 10, b"hello").unwrap();
        assert_eq!(m.version, 5);
        assert_eq!(open_owner(&root, &m).unwrap(), b"hello");
        // The server swaps the id or the timestamp: v5 notices.
        let mut swapped = m.clone();
        swapped.message_id = "m2".into();
        assert_eq!(open_owner(&root, &swapped), Err(Error::Decrypt));
        let mut moved = m.clone();
        moved.timestamp = 11;
        assert_eq!(open_owner(&root, &moved), Err(Error::Decrypt));
        // A tombstone opens as one, and is padded like the message.
        let t = seal_owner_tombstone(&root, 4, "th", "m1", 10, Some("did:plc:b")).unwrap();
        assert_eq!(t.encrypted.len(), m.encrypted.len());
        assert_eq!(
            open_owner_content(&root, &t).unwrap(),
            OwnerContent::Tombstone {
                author: Some("did:plc:b".into())
            }
        );
        assert!(open_owner(&root, &t).is_err());
        let any = seal_owner_tombstone(&root, 4, "th", "m1", 10, None).unwrap();
        assert_eq!(
            open_owner_content(&root, &any).unwrap(),
            OwnerContent::Tombstone { author: None }
        );
        // Downgrading the version byte changes key and AAD: refused.
        let mut v3 = m.clone();
        v3.version = 3;
        assert_eq!(open_owner(&root, &v3), Err(Error::Decrypt));
    }

    #[test]
    fn sender_message_key_matches_spec_string() {
        let mek = Mek::generate(&[[1u8; 32]]).unwrap();
        let k = sender_message_key(&mek, "ab", "m1", 42);
        let info = b"minos.kdf.mek.single_message_key:;message_id=m1;thread_id=6162;timestamp=42";
        assert_eq!(*k, kdf32(mek.secret(), Some(&minos_salt()), info));
    }

    #[test]
    fn sender_messages_refuse_the_v10_suite() {
        let t = crate::sign::Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[3; 32]));
        let mek = Mek::generate(&[[1; 32]]).unwrap();
        let sealed = seal_sender(&mek, "t", "m", 5, b"hi", &t).unwrap();
        assert_eq!(open_sender(&sealed, "t", &mek).unwrap(), b"hi");
        // Same key, AAD and a valid signature, but sealed under suite 0x01.
        let key = sender_message_key(&mek, "t", "m", 5);
        let aad = sender_aad(mek.id(), "m", &sealed.sender_transport_pub, "t", 5);
        let ct = aead::encrypt(Suite::GcmExtended, &key, &aad, &pad(b"hi")).unwrap();
        let sig = t.sign_transport(&[MESSAGE_SIG_PREFIX, &ct].concat());
        let mut down = sealed.clone();
        down.signed_enc_message = [sig.as_slice(), &ct].concat();
        assert_eq!(open_sender(&down, "t", &mek), Err(Error::Unsupported(0x01)));
    }

    #[test]
    fn legacy_owner_messages_still_accept_the_v10_suite() {
        let root = [5u8; 32];
        for version in [0u8, 2, 3, 4] {
            let key = owner_message_key_versioned(version, &root, 2, "th").unwrap();
            let m = OwnerMessage {
                thread_id: "th".into(),
                message_id: "m".into(),
                seq: None,
                timestamp: 1,
                epoch_seq: 2,
                version,
                encrypted: aead::encrypt(
                    Suite::GcmExtended,
                    &key,
                    &owner_aad(version, "th", "m", 1, None).unwrap(),
                    &pad(b"old"),
                )
                .unwrap(),
                sequencer_receipt: None,
            };
            assert_eq!(open_owner(&root, &m).unwrap(), b"old");
        }
    }

    #[test]
    fn v5_owner_messages_refuse_the_v10_suite() {
        let root = [5u8; 32];
        let key = owner_message_key_versioned(OWNER_VERSION, &root, 2, "th").unwrap();
        let aad = owner_aad(OWNER_VERSION, "th", "m", 1, None).unwrap();
        let plaintext = pad_slices(&[&[KIND_FRAME], b"tampered"]);
        let m = OwnerMessage {
            thread_id: "th".into(),
            message_id: "m".into(),
            seq: None,
            timestamp: 1,
            epoch_seq: 2,
            version: OWNER_VERSION,
            encrypted: aead::encrypt(Suite::GcmExtended, &key, &aad, &plaintext).unwrap(),
            sequencer_receipt: None,
        };
        assert_eq!(open_owner(&root, &m), Err(Error::Unsupported(0x01)));
        assert_eq!(open_owner_content(&root, &m), Err(Error::Unsupported(0x01)));
    }

    #[test]
    fn v5_owner_messages_reject_empty_ciphertext() {
        let root = [5u8; 32];
        let m = OwnerMessage {
            thread_id: "th".into(),
            message_id: "m".into(),
            seq: None,
            timestamp: 1,
            epoch_seq: 2,
            version: OWNER_VERSION,
            encrypted: Vec::new(),
            sequencer_receipt: None,
        };
        assert_eq!(
            open_owner(&root, &m),
            Err(Error::Malformed("empty ciphertext"))
        );
        assert_eq!(
            open_owner_content(&root, &m),
            Err(Error::Malformed("empty ciphertext"))
        );
    }
}
