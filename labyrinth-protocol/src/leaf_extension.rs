//! Shared `0xFF02` MLS `LeafNode` extension codec for Partridge epoch floor binding
//! (Workstream D §1a).
//!
//! Fixed 58-byte big-endian binary wire layout:
//! ```text
//! offset  len  field
//!   0      2   version       (u16 big-endian, must equal 1)
//!   2     16   genesis_id    (SHA-256("partridge.genesis-id.v1\0" || epoch0_head)[..16])
//!  18      8   epoch_floor   (u64 big-endian, must be <= MAX_EPOCH_FLOOR = 2^53 - 1)
//!  26     32   epoch_pk_hash (SHA-256("partridge.epoch-pk-hash.v1\0" || hawk_enc_public_bytes))
//! ```

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{ProtocolError, Result};

/// Private-use MLS `LeafNode` extension type (`0xFF02`) carrying the Partridge epoch floor binding.
pub const PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE: u16 = 0xFF02;

/// Wire format version for `0xFF02` [`PartridgeEpochFloorExt`].
pub const PARTRIDGE_EPOCH_FLOOR_EXTENSION_VERSION: u16 = 1;

/// Exact encoded byte length of a v1 [`PartridgeEpochFloorExt`].
pub const PARTRIDGE_EPOCH_FLOOR_EXTENSION_LEN: usize = 58;

/// Maximum permitted `epoch_floor` (`2^53 - 1`, IEEE 754 / ATProto safe integer ceiling).
pub const MAX_EPOCH_FLOOR: u64 = 9_007_199_254_740_991;

const GENESIS_ID_DOMAIN: &[u8] = b"partridge.genesis-id.v1\0";
const EPOCH_PK_HASH_DOMAIN: &[u8] = b"partridge.epoch-pk-hash.v1\0";

/// Derive the 16-byte Partridge genesis identifier from epoch 0's `epochHead`:
/// `SHA-256(b"partridge.genesis-id.v1\0" || epoch0_head)[..16]`.
pub fn derive_partridge_genesis_id(epoch0_head: &[u8; 32]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(GENESIS_ID_DOMAIN);
    hasher.update(epoch0_head);
    let digest: [u8; 32] = hasher.finalize().into();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Derive the 32-byte Partridge epoch encryption public key hash from raw
/// `HawkEncPublic` bytes (`X25519(32) || ML-KEM-768 ek(1184)`):
/// `SHA-256(b"partridge.epoch-pk-hash.v1\0" || hawk_enc_public_bytes)`.
pub fn derive_partridge_epoch_pk_hash(hawk_enc_public_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(EPOCH_PK_HASH_DOMAIN);
    hasher.update(hawk_enc_public_bytes);
    hasher.finalize().into()
}

/// `0xFF02` MLS `LeafNode` extension payload binding a chat leaf to its account's
/// Partridge epoch floor and Hawk encryption key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PartridgeEpochFloorExt {
    pub genesis_id: [u8; 16],
    pub epoch_floor: u64,
    pub epoch_pk_hash: [u8; 32],
}

impl PartridgeEpochFloorExt {
    /// Construct and validate a [`PartridgeEpochFloorExt`] directly from
    /// `epoch0_head`, `epoch_floor`, and `hawk_enc_public_bytes`.
    pub fn from_epoch_material(
        epoch0_head: &[u8; 32],
        epoch_floor: u64,
        hawk_enc_public_bytes: &[u8],
    ) -> Result<Self> {
        if epoch_floor > MAX_EPOCH_FLOOR {
            return Err(ProtocolError::MalformedLeafExtension(
                "epoch_floor exceeds MAX_EPOCH_FLOOR",
            ));
        }
        Ok(Self {
            genesis_id: derive_partridge_genesis_id(epoch0_head),
            epoch_floor,
            epoch_pk_hash: derive_partridge_epoch_pk_hash(hawk_enc_public_bytes),
        })
    }

    /// Encode into the exact 58-byte big-endian wire representation.
    pub fn encode(&self) -> Result<[u8; PARTRIDGE_EPOCH_FLOOR_EXTENSION_LEN]> {
        if self.epoch_floor > MAX_EPOCH_FLOOR {
            return Err(ProtocolError::MalformedLeafExtension(
                "epoch_floor exceeds MAX_EPOCH_FLOOR",
            ));
        }
        let mut out = [0u8; PARTRIDGE_EPOCH_FLOOR_EXTENSION_LEN];
        out[0..2].copy_from_slice(&PARTRIDGE_EPOCH_FLOOR_EXTENSION_VERSION.to_be_bytes());
        out[2..18].copy_from_slice(&self.genesis_id);
        out[18..26].copy_from_slice(&self.epoch_floor.to_be_bytes());
        out[26..58].copy_from_slice(&self.epoch_pk_hash);
        Ok(out)
    }

    /// Decode and strictly validate a 58-byte wire payload.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PARTRIDGE_EPOCH_FLOOR_EXTENSION_LEN {
            return Err(ProtocolError::MalformedLeafExtension(
                "extension payload must be exactly 58 bytes",
            ));
        }
        let version = u16::from_be_bytes([bytes[0], bytes[1]]);
        if version != PARTRIDGE_EPOCH_FLOOR_EXTENSION_VERSION {
            return Err(ProtocolError::MalformedLeafExtension(
                "unsupported extension version",
            ));
        }
        let mut genesis_id = [0u8; 16];
        genesis_id.copy_from_slice(&bytes[2..18]);
        let mut floor_bytes = [0u8; 8];
        floor_bytes.copy_from_slice(&bytes[18..26]);
        let epoch_floor = u64::from_be_bytes(floor_bytes);
        if epoch_floor > MAX_EPOCH_FLOOR {
            return Err(ProtocolError::MalformedLeafExtension(
                "epoch_floor exceeds MAX_EPOCH_FLOOR",
            ));
        }
        let mut epoch_pk_hash = [0u8; 32];
        epoch_pk_hash.copy_from_slice(&bytes[26..58]);
        Ok(Self {
            genesis_id,
            epoch_floor,
            epoch_pk_hash,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_determinism() {
        let epoch0_head = [0x42u8; 32];
        let hawk_pk = [0x7bu8; 1216];
        let ext = PartridgeEpochFloorExt::from_epoch_material(&epoch0_head, 17, &hawk_pk).unwrap();
        assert_eq!(ext.genesis_id, derive_partridge_genesis_id(&epoch0_head));
        assert_eq!(ext.epoch_pk_hash, derive_partridge_epoch_pk_hash(&hawk_pk));

        let encoded = ext.encode().unwrap();
        assert_eq!(encoded.len(), PARTRIDGE_EPOCH_FLOOR_EXTENSION_LEN);
        assert_eq!(&encoded[0..2], &1u16.to_be_bytes());
        assert_eq!(&encoded[2..18], &ext.genesis_id);
        assert_eq!(&encoded[18..26], &17u64.to_be_bytes());
        assert_eq!(&encoded[26..58], &ext.epoch_pk_hash);

        let decoded = PartridgeEpochFloorExt::decode(&encoded).unwrap();
        assert_eq!(decoded, ext);

        // Domain separation between genesis_id and epoch_pk_hash even on identical input bytes.
        let same_input = [0x99u8; 32];
        let gid = derive_partridge_genesis_id(&same_input);
        let pkh = derive_partridge_epoch_pk_hash(&same_input);
        assert_ne!(&gid[..], &pkh[..16]);
    }

    #[test]
    fn rejects_invalid_length_version_and_overflow() {
        let ext = PartridgeEpochFloorExt {
            genesis_id: [0x11; 16],
            epoch_floor: MAX_EPOCH_FLOOR,
            epoch_pk_hash: [0x22; 32],
        };
        let encoded = ext.encode().unwrap();
        assert_eq!(PartridgeEpochFloorExt::decode(&encoded).unwrap(), ext);

        // Wrong lengths
        assert!(matches!(
            PartridgeEpochFloorExt::decode(&encoded[..57]),
            Err(ProtocolError::MalformedLeafExtension(_))
        ));
        let mut too_long = encoded.to_vec();
        too_long.push(0);
        assert!(matches!(
            PartridgeEpochFloorExt::decode(&too_long),
            Err(ProtocolError::MalformedLeafExtension(_))
        ));

        // Wrong versions (0 and 2)
        for bad_ver in [0u16, 2u16, u16::MAX] {
            let mut bad = encoded;
            bad[0..2].copy_from_slice(&bad_ver.to_be_bytes());
            assert!(matches!(
                PartridgeEpochFloorExt::decode(&bad),
                Err(ProtocolError::MalformedLeafExtension(_))
            ));
        }

        // Overflow epoch_floor > MAX_EPOCH_FLOOR on both encode and decode
        let overflow_ext = PartridgeEpochFloorExt {
            genesis_id: [0x11; 16],
            epoch_floor: MAX_EPOCH_FLOOR + 1,
            epoch_pk_hash: [0x22; 32],
        };
        assert!(matches!(
            overflow_ext.encode(),
            Err(ProtocolError::MalformedLeafExtension(_))
        ));
        let mut overflow_wire = encoded;
        overflow_wire[18..26].copy_from_slice(&(MAX_EPOCH_FLOOR + 1).to_be_bytes());
        assert!(matches!(
            PartridgeEpochFloorExt::decode(&overflow_wire),
            Err(ProtocolError::MalformedLeafExtension(_))
        ));
    }
}
