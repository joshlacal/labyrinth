//! GGM binary puncturable PRF key table (`VaultKeyTable`) for cryptographic
//! message shredding across explicit user-triggered Hard Shred Compaction Cuts
//! (`Workstream D §2`).
//!
//! Each `(thread_id, bucket_id)` maps to a depth-12 GGM binary tree ([`GgmBucket`])
//! covering `4,096` message slots (`0..4096`). An unpunctured bucket is a single
//! 32-byte root node; puncturing 1 index expands into at most 12 sibling subtree
//! keys (`<= 384` bytes of key material) while zeroizing every split parent key
//! along the path so the punctured leaf's MEK becomes information-theoretically
//! uncomputable.
//!
//! All key bytes implement [`Zeroize`] and zeroize on drop; `#![forbid(unsafe_code)]`
//! is enforced crate-wide.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aead::{self, Suite};
use crate::encoding::{kdf32, random};
use crate::mek::Mek;
use crate::message::{
    ArchivedReceipt, KIND_COMMITTED_FRAME, KIND_FRAME, OWNER_VERSION, OwnerContent, OwnerMessage,
    decode_owner_v5_content, owner_aad,
};
use crate::padding::{pad_slices, unpad_vec};
use crate::{Error, Result};

/// Depth of a [`GgmBucket`] binary puncturable PRF tree (`2^12 = 4,096` slots).
pub const GGM_DEPTH: u8 = 12;

/// Number of leaf slots per [`GgmBucket`] (`4,096`).
pub const GGM_BUCKET_CAPACITY: u16 = 1u16 << GGM_DEPTH;

/// Wire version of a serialized [`VaultKeyTable`].
pub const VAULT_KEY_TABLE_VERSION: u8 = 1;

/// Envelope tag byte prefixing `OwnerMessage.encrypted` for GGM-keyed owner
/// items (`0x07 || bucket_id(u32_be) || slot_index(u16_be) || dndk_gcm_ct`).
/// Distinct from `Suite::GcmExtended` (`0x01`), `Suite::DndkGcm` (`0x02`), and
/// `CIPHER_VERSION_SENDER_MLS_BOUND` (`0x06`), preserving 100% ATProto Space
/// `ownerBatch` lexicon compatibility.
pub const OWNER_GGM_ENVELOPE_TAG: u8 = 0x07;

const GGM_LEFT_DOMAIN: &[u8] = b"partridge.ggm.left.v1";
const GGM_RIGHT_DOMAIN: &[u8] = b"partridge.ggm.right.v1";
const GGM_MEK_DOMAIN: &[u8] = b"partridge.ggm.mek.v1";
const VAULT_KEY_TABLE_AAD_PREFIX: &[u8] = b"partridge.vault_key_table.v1\0";
const OWNER_GGM_ITEM_KEY_DOMAIN: &[u8] = b"partridge.ggm.owner_item_key.v1";
const OWNER_GGM_ITEM_AAD_SEP: &[u8] = b"\0partridge.ggm.owner_item_v1\0";

#[inline]
fn expand_left(key: &[u8; 32]) -> [u8; 32] {
    *blake3::keyed_hash(key, GGM_LEFT_DOMAIN).as_bytes()
}

#[inline]
fn expand_right(key: &[u8; 32]) -> [u8; 32] {
    *blake3::keyed_hash(key, GGM_RIGHT_DOMAIN).as_bytes()
}

#[inline]
fn extract_leaf_mek(leaf_key: &[u8; 32]) -> [u8; 32] {
    *blake3::keyed_hash(leaf_key, GGM_MEK_DOMAIN).as_bytes()
}

/// Derive a descendant node key from `(parent_key, parent_depth)` down to
/// `(child_prefix, child_depth)` where `child_depth >= parent_depth` and
/// `child_prefix >> (child_depth - parent_depth) == parent_prefix`.
fn derive_descendant_key(
    parent_key: &[u8; 32],
    parent_depth: u8,
    child_prefix: u16,
    child_depth: u8,
) -> Zeroizing<[u8; 32]> {
    debug_assert!(child_depth >= parent_depth && child_depth <= GGM_DEPTH);
    let mut cur = Zeroizing::new(*parent_key);
    let steps = child_depth - parent_depth;
    for step in 0..steps {
        let shift = steps - 1 - step;
        let bit = (child_prefix >> shift) & 1;
        let next = if bit == 0 {
            expand_left(&cur)
        } else {
            expand_right(&cur)
        };
        *cur = next;
    }
    cur
}

/// Convert a 12-byte Conversation Space `mek_id` into its canonical 16-byte
/// [`VaultKeyTable::ingested_meks`] key (`mek_id(12) || 0x00_00_00_00`).
pub fn ingested_mek_key(mek_id: &[u8; 12]) -> [u8; 16] {
    let mut key = [0u8; 16];
    key[..12].copy_from_slice(mek_id);
    key
}

/// One frontier node covering a dyadic subtree of a [`GgmBucket`].
///
/// At `depth` (`0..=12`), `prefix_bits` holds the `depth` path bits from the
/// root (MSB-first, `prefix_bits < (1 << depth)`), covering the contiguous leaf
/// interval `[start, end)` where `start = prefix_bits << (12 - depth)` and
/// `size = 1 << (12 - depth)`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct GgmNode {
    pub prefix_bits: u16,
    pub depth: u8,
    pub node_key: [u8; 32],
}

impl core::fmt::Debug for GgmNode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GgmNode")
            .field("prefix_bits", &self.prefix_bits)
            .field("depth", &self.depth)
            .field("node_key", &"<redacted>")
            .finish()
    }
}

impl GgmNode {
    fn validate(&self) -> Result<()> {
        if self.depth > GGM_DEPTH {
            return Err(Error::Malformed("ggm node depth out of range"));
        }
        let max_prefix = 1u16 << self.depth;
        if self.prefix_bits >= max_prefix {
            return Err(Error::Malformed("ggm node prefix_bits out of range"));
        }
        Ok(())
    }

    #[inline]
    fn interval_start(&self) -> u16 {
        self.prefix_bits << (GGM_DEPTH - self.depth)
    }

    #[inline]
    fn interval_len(&self) -> u16 {
        1u16 << (GGM_DEPTH - self.depth)
    }

    #[inline]
    fn interval_end(&self) -> u16 {
        self.interval_start() + self.interval_len()
    }

    #[inline]
    fn covers_index(&self, index: u16) -> bool {
        (index >> (GGM_DEPTH - self.depth)) == self.prefix_bits
    }
}

/// Compact GGM binary puncturable PRF frontier for `4,096` message slots.
///
/// Nodes are stored sorted by [`GgmNode::interval_start`] as strictly disjoint
/// dyadic intervals.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct GgmBucket {
    nodes: Vec<GgmNode>,
}

impl core::fmt::Debug for GgmBucket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GgmBucket")
            .field("node_count", &self.nodes.len())
            .field("live_count", &self.live_count())
            .finish()
    }
}

impl GgmBucket {
    /// Construct an unpunctured bucket from a 32-byte root seed (1 node, 4,096 live slots).
    pub fn new(root_seed: [u8; 32]) -> Self {
        Self {
            nodes: vec![GgmNode {
                prefix_bits: 0,
                depth: 0,
                node_key: root_seed,
            }],
        }
    }

    /// Generate an unpunctured bucket with a fresh CSPRNG root seed.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        random(seed.as_mut())?;
        Ok(Self::new(*seed))
    }

    /// Validate and construct a bucket from an explicit frontier node list.
    /// Rejects out-of-range depths/prefixes and overlapping subtrees.
    pub fn from_nodes(mut nodes: Vec<GgmNode>) -> Result<Self> {
        if nodes.len() > GGM_BUCKET_CAPACITY as usize {
            return Err(Error::Malformed("ggm bucket exceeds capacity"));
        }
        for n in &nodes {
            n.validate()?;
        }
        nodes.sort_unstable_by_key(|n| (n.interval_start(), n.depth));
        for pair in nodes.windows(2) {
            if pair[0].interval_end() > pair[1].interval_start() {
                return Err(Error::Malformed("overlapping ggm frontier nodes"));
            }
        }
        Ok(Self { nodes })
    }

    /// Read-only view of the canonical sorted frontier nodes.
    pub fn nodes(&self) -> &[GgmNode] {
        &self.nodes
    }

    /// Number of frontier nodes currently retained (`1` initially, `<= 12` after 1 puncture).
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Number of unpunctured leaf slots remaining (`0..=4096`).
    pub fn live_count(&self) -> u16 {
        self.nodes.iter().map(GgmNode::interval_len).sum()
    }

    /// Derive the 32-byte leaf MEK for `index` (`0..4096`), or `None` if `index`
    /// is out of range or has been punctured.
    pub fn derive_mek(&self, index: u16) -> Option<[u8; 32]> {
        if index >= GGM_BUCKET_CAPACITY {
            return None;
        }
        // Binary search on sorted disjoint intervals `[start, end)`.
        let pos = self
            .nodes
            .partition_point(|n| n.interval_start() <= index)
            .checked_sub(1)?;
        let node = &self.nodes[pos];
        if !node.covers_index(index) {
            return None;
        }
        let leaf_key = derive_descendant_key(&node.node_key, node.depth, index, GGM_DEPTH);
        Some(extract_leaf_mek(&leaf_key))
    }

    /// Permanently puncture `index` (`0..4096`), splitting its covering subtree
    /// along the root-to-leaf path, zeroizing every split parent key, and
    /// dropping the target leaf key. Idempotent if `index` is already punctured.
    pub fn puncture(&mut self, index: u16) -> Result<()> {
        if index >= GGM_BUCKET_CAPACITY {
            return Err(Error::Malformed("ggm puncture index out of range"));
        }
        let Some(pos) = self
            .nodes
            .partition_point(|n| n.interval_start() <= index)
            .checked_sub(1)
        else {
            return Ok(());
        };
        if !self.nodes[pos].covers_index(index) {
            return Ok(());
        }
        let removed = self.nodes.remove(pos);
        let mut cur_prefix = removed.prefix_bits;
        let mut cur_key = Zeroizing::new(removed.node_key);
        let start_depth = removed.depth;
        drop(removed);

        let mut siblings = Vec::with_capacity((GGM_DEPTH - start_depth) as usize);
        for level in start_depth..GGM_DEPTH {
            let bit = (index >> (GGM_DEPTH - 1 - level)) & 1;
            let left_key = Zeroizing::new(expand_left(&cur_key));
            let right_key = Zeroizing::new(expand_right(&cur_key));
            if bit == 0 {
                siblings.push(GgmNode {
                    prefix_bits: (cur_prefix << 1) | 1,
                    depth: level + 1,
                    node_key: *right_key,
                });
                cur_prefix <<= 1;
                *cur_key = *left_key;
            } else {
                siblings.push(GgmNode {
                    prefix_bits: cur_prefix << 1,
                    depth: level + 1,
                    node_key: *left_key,
                });
                cur_prefix = (cur_prefix << 1) | 1;
                *cur_key = *right_key;
            }
        }
        // `cur_key` now holds the punctured leaf key; zeroize on drop without storing.
        drop(cur_key);

        self.nodes.extend(siblings);
        self.nodes
            .sort_unstable_by_key(|n| (n.interval_start(), n.depth));
        Ok(())
    }

    /// Monotonically merge punctures from `other` into `self` by computing the
    /// exact intersection of their unpunctured dyadic frontiers.
    ///
    /// Punctured indices NEVER resurrect. Verifies constant-time seed
    /// consistency on every overlapping subtree so merging buckets derived from
    /// different root seeds fails closed.
    pub fn merge_punctures(&mut self, other: &Self) -> Result<()> {
        let mut out = Vec::new();
        let mut i = 0usize;
        let mut j = 0usize;
        while i < self.nodes.len() && j < other.nodes.len() {
            let a = &self.nodes[i];
            let b = &other.nodes[j];
            let a_start = a.interval_start();
            let a_end = a.interval_end();
            let b_start = b.interval_start();
            let b_end = b.interval_end();
            if a_end <= b_start {
                i += 1;
                continue;
            }
            if b_end <= a_start {
                j += 1;
                continue;
            }
            // Overlapping dyadic intervals: one is necessarily contained in the other.
            if a.depth == b.depth {
                debug_assert_eq!(a.prefix_bits, b.prefix_bits);
                if !bool::from(a.node_key.ct_eq(&b.node_key)) {
                    return Err(Error::Malformed("ggm bucket merge key mismatch"));
                }
                out.push(a.clone());
                i += 1;
                j += 1;
            } else if a.depth < b.depth {
                // `b` is strictly inside `a`; verify `b.node_key` derives from `a.node_key`.
                let expected = derive_descendant_key(&a.node_key, a.depth, b.prefix_bits, b.depth);
                if !bool::from(expected.ct_eq(&b.node_key)) {
                    return Err(Error::Malformed("ggm bucket merge key mismatch"));
                }
                out.push(b.clone());
                j += 1;
                if b_end == a_end {
                    i += 1;
                }
            } else {
                // `a` is strictly inside `b`; verify `a.node_key` derives from `b.node_key`.
                let expected = derive_descendant_key(&b.node_key, b.depth, a.prefix_bits, a.depth);
                if !bool::from(expected.ct_eq(&a.node_key)) {
                    return Err(Error::Malformed("ggm bucket merge key mismatch"));
                }
                out.push(a.clone());
                i += 1;
                if a_end == b_end {
                    j += 1;
                }
            }
        }
        // Replace frontier while zeroizing every superseded parent node in `self`.
        self.nodes.zeroize();
        self.nodes = out;
        Ok(())
    }
}

/// Authenticated table of surviving GGM puncturable buckets and ingested
/// Conversation Space MEKs sealed inside a Hard Shred Compaction Cut epoch
/// (`Workstream D §2`).
#[derive(Clone, PartialEq, Eq)]
pub struct VaultKeyTable {
    pub version: u8,
    pub compacted_through_epoch: Option<u64>,
    pub ggm_buckets: BTreeMap<(String, u32), GgmBucket>,
    pub ingested_meks: BTreeMap<[u8; 16], [u8; 32]>,
}

impl Default for VaultKeyTable {
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for VaultKeyTable {
    fn zeroize(&mut self) {
        for bucket in self.ggm_buckets.values_mut() {
            bucket.zeroize();
        }
        self.ggm_buckets.clear();
        for secret in self.ingested_meks.values_mut() {
            secret.zeroize();
        }
        self.ingested_meks.clear();
    }
}

impl Drop for VaultKeyTable {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl core::fmt::Debug for VaultKeyTable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VaultKeyTable")
            .field("version", &self.version)
            .field("compacted_through_epoch", &self.compacted_through_epoch)
            .field("ggm_bucket_count", &self.ggm_buckets.len())
            .field("ingested_mek_count", &self.ingested_meks.len())
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GgmNodeWire {
    p: u16,
    d: u8,
    #[serde(with = "serde_bytes")]
    k: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GgmBucketWire {
    t: String,
    b: u32,
    n: Vec<GgmNodeWire>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IngestedMekWire {
    #[serde(with = "serde_bytes")]
    id: [u8; 16],
    #[serde(with = "serde_bytes")]
    k: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultKeyTableWire {
    v: u8,
    c: Option<u64>,
    g: Vec<GgmBucketWire>,
    m: Vec<IngestedMekWire>,
}

fn vault_key_table_key(epoch_root: &[u8; 32], epoch_seq: u64) -> Zeroizing<[u8; 32]> {
    let info = format!("partridge.vault_key_table.key.v1:{epoch_seq}");
    Zeroizing::new(kdf32(epoch_root, None, info.as_bytes()))
}

fn vault_key_table_aad(account_did: &str, epoch_seq: u64, epoch_head: &[u8; 32]) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(VAULT_KEY_TABLE_AAD_PREFIX.len() + 4 + account_did.len() + 8 + 32);
    aad.extend_from_slice(VAULT_KEY_TABLE_AAD_PREFIX);
    labyrinth_protocol::transcripts::push_len_prefixed(&mut aad, account_did.as_bytes());
    aad.extend_from_slice(&epoch_seq.to_be_bytes());
    aad.extend_from_slice(epoch_head);
    aad
}

impl VaultKeyTable {
    /// Construct an empty v1 [`VaultKeyTable`].
    pub fn new() -> Self {
        Self {
            version: VAULT_KEY_TABLE_VERSION,
            compacted_through_epoch: None,
            ggm_buckets: BTreeMap::new(),
            ingested_meks: BTreeMap::new(),
        }
    }

    /// Insert or replace a GGM bucket for `(thread_id, bucket_id)`.
    pub fn insert_bucket(
        &mut self,
        thread_id: impl Into<String>,
        bucket_id: u32,
        bucket: GgmBucket,
    ) {
        self.ggm_buckets
            .insert((thread_id.into(), bucket_id), bucket);
    }

    /// Derive the slot MEK for `(thread_id, bucket_id, slot_index)`, or `None`
    /// if the bucket does not exist or the slot has been punctured.
    pub fn derive_slot_mek(
        &self,
        thread_id: &str,
        bucket_id: u32,
        slot_index: u16,
    ) -> Option<[u8; 32]> {
        self.ggm_buckets
            .get(&(thread_id.to_owned(), bucket_id))
            .and_then(|b| b.derive_mek(slot_index))
    }

    /// Puncture `(thread_id, bucket_id, slot_index)` in place. Returns `Ok(true)`
    /// if the bucket existed (and was punctured or already punctured), `Ok(false)`
    /// if no such bucket was present.
    pub fn puncture_slot(
        &mut self,
        thread_id: &str,
        bucket_id: u32,
        slot_index: u16,
    ) -> Result<bool> {
        if let Some(bucket) = self.ggm_buckets.get_mut(&(thread_id.to_owned(), bucket_id)) {
            bucket.puncture(slot_index)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Insert an explicit 16-byte-keyed ingested MEK secret.
    pub fn insert_ingested_mek(&mut self, mek_id: [u8; 16], secret: [u8; 32]) {
        self.ingested_meks.insert(mek_id, secret);
    }

    /// Ingest a Conversation Space [`Mek`] under its canonical 16-byte key
    /// (`ingested_mek_key(mek.id())`).
    pub fn ingest_conversation_mek(&mut self, mek: &Mek) {
        self.ingested_meks
            .insert(ingested_mek_key(mek.id()), *mek.secret());
    }

    /// Look up an ingested MEK by its 16-byte key.
    pub fn lookup_ingested_mek(&self, mek_id: &[u8; 16]) -> Option<[u8; 32]> {
        self.ingested_meks.get(mek_id).copied()
    }

    /// Look up an ingested Conversation Space MEK by its 12-byte `mek_id`.
    pub fn lookup_conversation_mek(&self, mek_id: &[u8; 12]) -> Option<[u8; 32]> {
        self.lookup_ingested_mek(&ingested_mek_key(mek_id))
    }

    /// Zeroize and permanently remove `mek_id` from `ingested_meks`.
    pub fn shred_ingested_mek(&mut self, mek_id: &[u8; 16]) -> bool {
        if let Some(mut secret) = self.ingested_meks.remove(mek_id) {
            secret.zeroize();
            true
        } else {
            false
        }
    }

    /// Zeroize and permanently remove a 12-byte Conversation Space `mek_id` from `ingested_meks`.
    pub fn shred_conversation_mek(&mut self, mek_id: &[u8; 12]) -> bool {
        self.shred_ingested_mek(&ingested_mek_key(mek_id))
    }

    /// Merge concurrent GGM punctures from `other` into `self` monotonically
    /// (for every bucket present in both tables, computes exact dyadic
    /// intersection; punctured slots never resurrect).
    pub fn merge_punctures(&mut self, other: &Self) -> Result<()> {
        for (key, other_bucket) in &other.ggm_buckets {
            if let Some(my_bucket) = self.ggm_buckets.get_mut(key) {
                my_bucket.merge_punctures(other_bucket)?;
            }
        }
        Ok(())
    }

    /// Seal this table with canonical DAG-CBOR + `AES-256-DNDK-GCM`, bound via
    /// `VAULT_KEY_TABLE_AAD` to `(account_did, epoch_seq, epoch_head)`.
    pub fn seal(
        &self,
        epoch_root: &[u8; 32],
        account_did: &str,
        epoch_seq: u64,
        epoch_head: &[u8; 32],
    ) -> Result<Vec<u8>> {
        if self.version != VAULT_KEY_TABLE_VERSION {
            return Err(Error::Unsupported(self.version));
        }
        if account_did.is_empty() {
            return Err(Error::Malformed("vault key table account_did empty"));
        }
        let wire = VaultKeyTableWire {
            v: self.version,
            c: self.compacted_through_epoch,
            g: self
                .ggm_buckets
                .iter()
                .map(|((thread_id, bucket_id), bucket)| GgmBucketWire {
                    t: thread_id.clone(),
                    b: *bucket_id,
                    n: bucket
                        .nodes
                        .iter()
                        .map(|n| GgmNodeWire {
                            p: n.prefix_bits,
                            d: n.depth,
                            k: n.node_key,
                        })
                        .collect(),
                })
                .collect(),
            m: self
                .ingested_meks
                .iter()
                .map(|(id, secret)| IngestedMekWire {
                    id: *id,
                    k: *secret,
                })
                .collect(),
        };
        let plaintext = Zeroizing::new(
            serde_ipld_dagcbor::to_vec(&wire)
                .map_err(|_| Error::Malformed("vault key table DAG-CBOR encode"))?,
        );
        let key = vault_key_table_key(epoch_root, epoch_seq);
        let aad = vault_key_table_aad(account_did, epoch_seq, epoch_head);
        aead::seal(&key, &aad, &plaintext)
    }

    /// Authenticate and decrypt a sealed [`VaultKeyTable`] bound to
    /// `(account_did, epoch_seq, epoch_head)`.
    pub fn open(
        blob: &[u8],
        epoch_root: &[u8; 32],
        account_did: &str,
        epoch_seq: u64,
        epoch_head: &[u8; 32],
    ) -> Result<Self> {
        if account_did.is_empty() {
            return Err(Error::Malformed("vault key table account_did empty"));
        }
        let key = vault_key_table_key(epoch_root, epoch_seq);
        let aad = vault_key_table_aad(account_did, epoch_seq, epoch_head);
        let plaintext = Zeroizing::new(aead::decrypt_suite(Suite::DndkGcm, &key, &aad, blob)?);
        let wire: VaultKeyTableWire = serde_ipld_dagcbor::from_slice(&plaintext)
            .map_err(|_| Error::Malformed("vault key table DAG-CBOR decode"))?;
        if wire.v != VAULT_KEY_TABLE_VERSION {
            return Err(Error::Unsupported(wire.v));
        }
        let mut ggm_buckets = BTreeMap::new();
        for bw in wire.g {
            let nodes: Vec<GgmNode> =
                bw.n.into_iter()
                    .map(|nw| GgmNode {
                        prefix_bits: nw.p,
                        depth: nw.d,
                        node_key: nw.k,
                    })
                    .collect();
            let bucket = GgmBucket::from_nodes(nodes)?;
            if ggm_buckets.insert((bw.t, bw.b), bucket).is_some() {
                return Err(Error::Malformed("duplicate ggm bucket in vault key table"));
            }
        }
        let mut ingested_meks = BTreeMap::new();
        for mw in wire.m {
            if ingested_meks.insert(mw.id, mw.k).is_some() {
                return Err(Error::Malformed(
                    "duplicate ingested mek in vault key table",
                ));
            }
        }
        Ok(Self {
            version: wire.v,
            compacted_through_epoch: wire.c,
            ggm_buckets,
            ingested_meks,
        })
    }
}

/// Returns `true` iff `msg` is a GGM-keyed `ownerBatch` item whose ciphertext
/// carries [`OWNER_GGM_ENVELOPE_TAG`] (`0x07`).
pub fn is_ggm_owner_message(msg: &OwnerMessage) -> bool {
    msg.version == OWNER_VERSION && msg.encrypted.first() == Some(&OWNER_GGM_ENVELOPE_TAG)
}

fn ggm_owner_item_key(slot_mek: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(kdf32(slot_mek, None, OWNER_GGM_ITEM_KEY_DOMAIN))
}

fn ggm_owner_item_aad(
    thread_id: &str,
    message_id: &str,
    timestamp: u64,
    bucket_id: u32,
    slot_index: u16,
    receipt: Option<&ArchivedReceipt>,
) -> Result<Vec<u8>> {
    let mut aad = owner_aad(OWNER_VERSION, thread_id, message_id, timestamp, receipt)?;
    aad.extend_from_slice(OWNER_GGM_ITEM_AAD_SEP);
    aad.extend_from_slice(&bucket_id.to_be_bytes());
    aad.extend_from_slice(&slot_index.to_be_bytes());
    Ok(aad)
}

#[allow(clippy::too_many_arguments)]
fn seal_owner_ggm_parts(
    table: &VaultKeyTable,
    epoch_seq: u64,
    thread_id: &str,
    bucket_id: u32,
    slot_index: u16,
    message_id: &str,
    seq: Option<u64>,
    timestamp: u64,
    parts: &[&[u8]],
    sequencer_receipt: Option<ArchivedReceipt>,
) -> Result<OwnerMessage> {
    if slot_index >= GGM_BUCKET_CAPACITY {
        return Err(Error::Malformed("ggm slot_index out of range"));
    }
    let slot_mek = Zeroizing::new(
        table
            .derive_slot_mek(thread_id, bucket_id, slot_index)
            .ok_or(Error::NotRecipient)?,
    );
    let key = ggm_owner_item_key(&slot_mek);
    let aad = ggm_owner_item_aad(
        thread_id,
        message_id,
        timestamp,
        bucket_id,
        slot_index,
        sequencer_receipt.as_ref(),
    )?;
    let padded = Zeroizing::new(pad_slices(parts));
    let mut encrypted = Vec::with_capacity(
        1 + 4
            + 2
            + 1
            + crate::aead::dndk_gcm::NONCE_LEN
            + padded.len()
            + crate::aead::dndk_gcm::TAG_LEN
            + crate::aead::dndk_gcm::KC_LEN,
    );
    encrypted.push(OWNER_GGM_ENVELOPE_TAG);
    encrypted.extend_from_slice(&bucket_id.to_be_bytes());
    encrypted.extend_from_slice(&slot_index.to_be_bytes());
    aead::seal_into(&mut encrypted, &key, &aad, &padded)?;
    Ok(OwnerMessage {
        thread_id: thread_id.to_owned(),
        message_id: message_id.to_owned(),
        seq,
        timestamp,
        epoch_seq,
        version: OWNER_VERSION,
        encrypted,
        sequencer_receipt,
    })
}

/// Seal a message frame into a GGM-keyed `ownerBatch` item bound to
/// `(thread_id, bucket_id, slot_index)` so it decrypts directly from
/// [`VaultKeyTable`] even after pre-cut epoch roots are shredded.
#[allow(clippy::too_many_arguments)]
pub fn seal_owner_ggm_item(
    table: &VaultKeyTable,
    epoch_seq: u64,
    thread_id: &str,
    bucket_id: u32,
    slot_index: u16,
    message_id: &str,
    timestamp: u64,
    data: &[u8],
) -> Result<OwnerMessage> {
    let kind = [KIND_FRAME];
    seal_owner_ggm_parts(
        table,
        epoch_seq,
        thread_id,
        bucket_id,
        slot_index,
        message_id,
        None,
        timestamp,
        &[&kind, data],
        None,
    )
}

/// Seal an `I13` receipt-committed frame into a GGM-keyed `ownerBatch` item.
#[allow(clippy::too_many_arguments)]
pub fn seal_owner_ggm_committed_item(
    table: &VaultKeyTable,
    epoch_seq: u64,
    thread_id: &str,
    bucket_id: u32,
    slot_index: u16,
    message_id: &str,
    timestamp: u64,
    frame_nonce: &[u8; 32],
    payload_bytes: &[u8],
    receipt: &ArchivedReceipt,
) -> Result<OwnerMessage> {
    let kind = [KIND_COMMITTED_FRAME];
    seal_owner_ggm_parts(
        table,
        epoch_seq,
        thread_id,
        bucket_id,
        slot_index,
        message_id,
        Some(receipt.signed.payload.seq),
        timestamp,
        &[&kind, frame_nonce.as_slice(), payload_bytes],
        Some(receipt.clone()),
    )
}

/// Open a GGM-keyed `ownerBatch` item directly from `table`, returning
/// [`Error::Shredded`] if its `(thread_id, bucket_id)` bucket exists and
/// `slot_index` has been punctured, or [`Error::NotRecipient`] if the bucket
/// is absent.
pub fn open_owner_ggm_item(table: &VaultKeyTable, msg: &OwnerMessage) -> Result<OwnerContent> {
    if msg.version != OWNER_VERSION {
        return Err(Error::Unsupported(msg.version));
    }
    let (header, ct) = msg
        .encrypted
        .split_first_chunk::<7>()
        .ok_or(Error::Malformed("ggm owner item header truncated"))?;
    if header[0] != OWNER_GGM_ENVELOPE_TAG {
        return Err(Error::Malformed("not a ggm owner item"));
    }
    let bucket_id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let slot_index = u16::from_be_bytes([header[5], header[6]]);
    if slot_index >= GGM_BUCKET_CAPACITY {
        return Err(Error::Malformed("ggm slot_index out of range"));
    }
    let bucket = table
        .ggm_buckets
        .get(&(msg.thread_id.clone(), bucket_id))
        .ok_or(Error::NotRecipient)?;
    let slot_mek = Zeroizing::new(bucket.derive_mek(slot_index).ok_or(Error::Shredded)?);
    let key = ggm_owner_item_key(&slot_mek);
    let aad = ggm_owner_item_aad(
        &msg.thread_id,
        &msg.message_id,
        msg.timestamp,
        bucket_id,
        slot_index,
        msg.sequencer_receipt.as_ref(),
    )?;
    let decrypted = aead::decrypt_suite(Suite::DndkGcm, &key, &aad, ct)?;
    let content = unpad_vec(decrypted)?;
    decode_owner_v5_content(content, msg.sequencer_receipt.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ggm_single_puncture_bounds_and_exact_survival() {
        let seed = [0x5au8; 32];
        let mut bucket = GgmBucket::new(seed);
        assert_eq!(bucket.node_count(), 1);
        assert_eq!(bucket.live_count(), GGM_BUCKET_CAPACITY);

        let before: Vec<[u8; 32]> = (0..GGM_BUCKET_CAPACITY)
            .map(|i| bucket.derive_mek(i).expect("live before puncture"))
            .collect();

        let victim: u16 = 1337;
        bucket.puncture(victim).unwrap();
        assert!(bucket.node_count() <= GGM_DEPTH as usize);
        assert_eq!(bucket.node_count(), 12);
        assert_eq!(bucket.live_count(), GGM_BUCKET_CAPACITY - 1);
        assert_eq!(bucket.derive_mek(victim), None);

        // Idempotent re-puncture keeps frontier identical.
        let snapshot = bucket.clone();
        bucket.puncture(victim).unwrap();
        assert_eq!(bucket, snapshot);

        for i in 0..GGM_BUCKET_CAPACITY {
            if i == victim {
                assert_eq!(bucket.derive_mek(i), None);
            } else {
                assert_eq!(bucket.derive_mek(i), Some(before[i as usize]));
            }
        }
    }

    #[test]
    fn ggm_multi_puncture_and_monotonic_merge() {
        let seed = [0x99u8; 32];
        let base = GgmBucket::new(seed);
        let mut dev_a = base.clone();
        let mut dev_b = base.clone();

        let a_del = [0u16, 1, 17, 512, 2047, 4095];
        let b_del = [1u16, 2, 17, 1024, 2048, 4094];
        for &i in &a_del {
            dev_a.puncture(i).unwrap();
        }
        for &i in &b_del {
            dev_b.puncture(i).unwrap();
        }
        let mut ab = dev_a.clone();
        ab.merge_punctures(&dev_b).unwrap();
        let mut ba = dev_b.clone();
        ba.merge_punctures(&dev_a).unwrap();
        assert_eq!(ab, ba, "merge_punctures must be commutative");

        let mut union_del = a_del.to_vec();
        union_del.extend_from_slice(&b_del);
        union_del.sort_unstable();
        union_del.dedup();
        assert_eq!(
            ab.live_count(),
            GGM_BUCKET_CAPACITY - union_del.len() as u16
        );

        for i in 0..GGM_BUCKET_CAPACITY {
            if union_del.contains(&i) {
                assert_eq!(ab.derive_mek(i), None, "slot {i} must stay punctured");
            } else {
                assert_eq!(ab.derive_mek(i), base.derive_mek(i));
            }
        }

        // Merging a bucket from a different root seed fails closed.
        let rogue = GgmBucket::new([0x11u8; 32]);
        assert!(ab.merge_punctures(&rogue).is_err());
    }

    #[test]
    fn vault_key_table_seal_open_and_aad_binding() {
        let mut table = VaultKeyTable::new();
        table.compacted_through_epoch = Some(0);
        let mut b = GgmBucket::new([0x22u8; 32]);
        b.puncture(42).unwrap();
        table.insert_bucket("thread-1", 0, b);
        table.insert_ingested_mek([0xabu8; 16], [0xcdu8; 32]);

        let root = [0x33u8; 32];
        let head = [0x44u8; 32];
        let did = "did:plc:alice";
        let blob = table.seal(&root, did, 1, &head).unwrap();
        let opened = VaultKeyTable::open(&blob, &root, did, 1, &head).unwrap();
        assert_eq!(opened, table);

        // Wrong DID, seq, head, or root fails AEAD decryption.
        assert_eq!(
            VaultKeyTable::open(&blob, &root, "did:plc:bob", 1, &head).err(),
            Some(Error::Decrypt)
        );
        assert_eq!(
            VaultKeyTable::open(&blob, &root, did, 2, &head).err(),
            Some(Error::Decrypt)
        );
        assert_eq!(
            VaultKeyTable::open(&blob, &root, did, 1, &[0x45u8; 32]).err(),
            Some(Error::Decrypt)
        );
        assert_eq!(
            VaultKeyTable::open(&blob, &[0x34u8; 32], did, 1, &head).err(),
            Some(Error::Decrypt)
        );
    }

    #[test]
    fn open_owner_ggm_item_distinguishes_shredded_missing_bucket_and_tampered() {
        let mut table = VaultKeyTable::new();
        table.insert_bucket("thread-a", 0, GgmBucket::new([0x77u8; 32]));

        let msg_live = seal_owner_ggm_item(&table, 0, "thread-a", 0, 1, "m-live", 10, b"ok")
            .expect("seal live");
        let msg_punctured =
            seal_owner_ggm_item(&table, 0, "thread-a", 0, 2, "m-shred", 20, b"gone")
                .expect("seal punctured");
        let mut msg_tampered =
            seal_owner_ggm_item(&table, 0, "thread-a", 0, 3, "m-tampered", 30, b"bad")
                .expect("seal tampered");
        // Flip a byte in the ciphertext portion (after the 7-byte header).
        let last = msg_tampered.encrypted.len() - 1;
        msg_tampered.encrypted[last] ^= 0xFF;

        table.puncture_slot("thread-a", 0, 2).unwrap();

        assert!(open_owner_ggm_item(&table, &msg_live).is_ok());
        assert_eq!(
            open_owner_ggm_item(&table, &msg_punctured).err(),
            Some(Error::Shredded)
        );
        assert_eq!(
            open_owner_ggm_item(&table, &msg_tampered).err(),
            Some(Error::Decrypt)
        );

        // Absent bucket reports NotRecipient (not Shredded).
        let empty_table = VaultKeyTable::new();
        assert_eq!(
            open_owner_ggm_item(&empty_table, &msg_live).err(),
            Some(Error::NotRecipient)
        );
    }
}
