//! Strict, fail-closed DID `Multikey` verification-method parsing shared by
//! server (`mls-ds`) and client (`catbird-mls`) repositories.
//!
//! Every strict decode enforces:
//! - Document owner match (`doc["id"]`)
//! - Verification method `controller` match
//! - `type == "Multikey"`
//! - `multibase::Base::Base58Btc` encoding
//! - Exact multicodec prefix and key byte length
//! - Full cryptographic point/key validation (P-256 SEC1, secp256k1 SEC1, Ed25519)
//! - Canonical raw key representations (`[u8; 33]` / `[u8; 32]`) decoupled from
//!   consumer curve-crate versions (`p256` 0.13 vs 0.14).

use std::collections::HashSet;

use ed25519_dalek::VerifyingKey as Ed25519VerifyingKey;
use k256::ecdsa::VerifyingKey as K256VerifyingKey;
use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use serde_json::Value;

/// Required `type` value on strict `Multikey` DID verification methods.
pub const MULTIKEY_TYPE: &str = "Multikey";

/// Multicodec varint prefix for compressed P-256 (`p256-pub`, `0x1200`).
pub const MULTICODEC_P256_PUB: [u8; 2] = [0x80, 0x24];
/// Multicodec varint prefix for compressed secp256k1 (`secp256k1-pub`, `0xe7`).
pub const MULTICODEC_SECP256K1_PUB: [u8; 2] = [0xe7, 0x01];
/// Multicodec varint prefix for Ed25519 (`ed25519-pub`, `0xed`).
pub const MULTICODEC_ED25519_PUB: [u8; 2] = [0xed, 0x01];

/// Byte length of a compressed SEC1 P-256 public key.
pub const P256_COMPRESSED_LEN: usize = 33;
/// Byte length of a compressed SEC1 secp256k1 public key.
pub const SECP256K1_COMPRESSED_LEN: usize = 33;
/// Byte length of an Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Canonical, cryptographically validated public key decoded from a `Multikey`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecodedMultikey {
    /// Compressed SEC1 P-256 public key (33 bytes, validated on-curve).
    P256([u8; P256_COMPRESSED_LEN]),
    /// Compressed SEC1 secp256k1 public key (33 bytes, validated on-curve).
    Secp256k1([u8; SECP256K1_COMPRESSED_LEN]),
    /// Ed25519 public key (32 bytes, validated via `ed25519_dalek::VerifyingKey::from_bytes`).
    Ed25519([u8; ED25519_PUBLIC_KEY_LEN]),
}

/// Selector for matching a single `verificationMethod` entry in a DID document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodSelector<'a> {
    /// Exact match on `method["id"] == id`.
    Exact(&'a str),
    /// Fragment match accepting either `"#fragment"` or `"{expected_did}#fragment"`.
    ///
    /// The input may be `"#fragment"`, `"fragment"`, or `"{expected_did}#fragment"`.
    /// If a non-empty DID prefix before `'#'` does not match `expected_did`, no method matches.
    Fragment(&'a str),
}

/// Typed fail-closed error returned by DID `Multikey` parsing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DidMultikeyError {
    #[error("DID document missing id")]
    MissingDocumentId,
    #[error("DID document id mismatch")]
    DocumentOwnerMismatch,
    #[error("DID document missing verificationMethod array")]
    MissingVerificationMethods,
    #[error("verification method not found")]
    MethodNotFound,
    #[error("duplicate or ambiguous verification method")]
    AmbiguousMethod,
    #[error("verification method missing id")]
    MissingMethodId,
    #[error("verification method controller mismatch")]
    ControllerMismatch,
    #[error("verification method type must be Multikey")]
    InvalidMethodType,
    #[error("verification method missing publicKeyMultibase")]
    MissingPublicKeyMultibase,
    #[error("invalid multibase encoding")]
    InvalidMultibase,
    #[error("publicKeyMultibase must use Base58Btc encoding")]
    InvalidMultibaseBase,
    #[error("unsupported or mismatched multicodec prefix")]
    UnsupportedMulticodec,
    #[error("invalid multikey byte length")]
    InvalidKeyLength,
    #[error("invalid cryptographic public key or off-curve point")]
    InvalidPublicKey,
}

pub type Result<T> = core::result::Result<T, DidMultikeyError>;

/// Normalize a DID by stripping any `#fragment` and trailing `/`.
pub fn normalize_did(raw: &str) -> &str {
    raw.split('#').next().unwrap_or(raw).trim_end_matches('/')
}

/// Decode and cryptographically validate a `Base58Btc`-encoded `Multikey` string.
pub fn decode_multikey(encoded: &str) -> Result<DecodedMultikey> {
    let (base, raw) = multibase::decode(encoded).map_err(|_| DidMultikeyError::InvalidMultibase)?;
    if base != multibase::Base::Base58Btc {
        return Err(DidMultikeyError::InvalidMultibaseBase);
    }
    if raw.len() < 2 {
        return Err(DidMultikeyError::InvalidKeyLength);
    }
    match [raw[0], raw[1]] {
        MULTICODEC_P256_PUB => {
            if raw.len() != 2 + P256_COMPRESSED_LEN {
                return Err(DidMultikeyError::InvalidKeyLength);
            }
            let key: [u8; P256_COMPRESSED_LEN] = raw[2..]
                .try_into()
                .map_err(|_| DidMultikeyError::InvalidKeyLength)?;
            P256VerifyingKey::from_sec1_bytes(&key)
                .map_err(|_| DidMultikeyError::InvalidPublicKey)?;
            Ok(DecodedMultikey::P256(key))
        }
        MULTICODEC_SECP256K1_PUB => {
            if raw.len() != 2 + SECP256K1_COMPRESSED_LEN {
                return Err(DidMultikeyError::InvalidKeyLength);
            }
            let key: [u8; SECP256K1_COMPRESSED_LEN] = raw[2..]
                .try_into()
                .map_err(|_| DidMultikeyError::InvalidKeyLength)?;
            K256VerifyingKey::from_sec1_bytes(&key)
                .map_err(|_| DidMultikeyError::InvalidPublicKey)?;
            Ok(DecodedMultikey::Secp256k1(key))
        }
        MULTICODEC_ED25519_PUB => {
            if raw.len() != 2 + ED25519_PUBLIC_KEY_LEN {
                return Err(DidMultikeyError::InvalidKeyLength);
            }
            let key: [u8; ED25519_PUBLIC_KEY_LEN] = raw[2..]
                .try_into()
                .map_err(|_| DidMultikeyError::InvalidKeyLength)?;
            Ed25519VerifyingKey::from_bytes(&key)
                .map_err(|_| DidMultikeyError::InvalidPublicKey)?;
            Ok(DecodedMultikey::Ed25519(key))
        }
        _ => Err(DidMultikeyError::UnsupportedMulticodec),
    }
}

/// Decode and validate a compressed P-256 `Multikey` (`[0x80, 0x24] || 33-byte SEC1`).
pub fn decode_p256_multikey(encoded: &str) -> Result<[u8; P256_COMPRESSED_LEN]> {
    match decode_multikey(encoded)? {
        DecodedMultikey::P256(key) => Ok(key),
        DecodedMultikey::Secp256k1(_) | DecodedMultikey::Ed25519(_) => {
            Err(DidMultikeyError::UnsupportedMulticodec)
        }
    }
}

/// Decode and validate a compressed secp256k1 `Multikey` (`[0xe7, 0x01] || 33-byte SEC1`).
pub fn decode_secp256k1_multikey(encoded: &str) -> Result<[u8; SECP256K1_COMPRESSED_LEN]> {
    match decode_multikey(encoded)? {
        DecodedMultikey::Secp256k1(key) => Ok(key),
        DecodedMultikey::P256(_) | DecodedMultikey::Ed25519(_) => {
            Err(DidMultikeyError::UnsupportedMulticodec)
        }
    }
}

/// Decode and validate an Ed25519 `Multikey` (`[0xed, 0x01] || 32-byte public key`).
pub fn decode_ed25519_multikey(encoded: &str) -> Result<[u8; ED25519_PUBLIC_KEY_LEN]> {
    match decode_multikey(encoded)? {
        DecodedMultikey::Ed25519(key) => Ok(key),
        DecodedMultikey::P256(_) | DecodedMultikey::Secp256k1(_) => {
            Err(DidMultikeyError::UnsupportedMulticodec)
        }
    }
}

/// Explicit legacy fallback for raw 33-byte (compressed) or 65-byte (uncompressed)
/// SEC1 P-256 keys encoded in `Base58Btc` `publicKeyMultibase` without a multicodec prefix.
///
/// Validates the curve point and returns the canonical 33-byte compressed SEC1 encoding.
pub fn decode_legacy_raw_p256_sec1_multibase(encoded: &str) -> Result<[u8; P256_COMPRESSED_LEN]> {
    let (base, raw) = multibase::decode(encoded).map_err(|_| DidMultikeyError::InvalidMultibase)?;
    if base != multibase::Base::Base58Btc {
        return Err(DidMultikeyError::InvalidMultibaseBase);
    }
    if raw.len() != 33 && raw.len() != 65 {
        return Err(DidMultikeyError::InvalidKeyLength);
    }
    let vk =
        P256VerifyingKey::from_sec1_bytes(&raw).map_err(|_| DidMultikeyError::InvalidPublicKey)?;
    let compressed = vk.to_sec1_point(true);
    compressed
        .as_bytes()
        .try_into()
        .map_err(|_| DidMultikeyError::InvalidKeyLength)
}

/// Verify that `doc["id"]` is present and, if `expected_did` is `Some`, equals it.
pub fn verify_document_owner<'a>(doc: &'a Value, expected_did: Option<&str>) -> Result<&'a str> {
    let doc_id = doc
        .get("id")
        .and_then(Value::as_str)
        .ok_or(DidMultikeyError::MissingDocumentId)?;
    if let Some(expected) = expected_did
        && doc_id != expected
    {
        return Err(DidMultikeyError::DocumentOwnerMismatch);
    }
    Ok(doc_id)
}

/// Strictly decode a single `verificationMethod` JSON object as a `Multikey`.
///
/// Enforces `controller == expected_controller`, `type == "Multikey"`, `Base58Btc`,
/// multicodec prefix, exact byte length, and cryptographic curve/key validity.
pub fn decode_multikey_method(
    method: &Value,
    expected_controller: &str,
) -> Result<DecodedMultikey> {
    decode_multikey_method_with_controller(method, expected_controller, false)
}

/// Strictly decode a single `verificationMethod` JSON object as a compressed P-256 `Multikey`.
pub fn decode_p256_multikey_method(
    method: &Value,
    expected_controller: &str,
) -> Result<[u8; P256_COMPRESSED_LEN]> {
    match decode_multikey_method(method, expected_controller)? {
        DecodedMultikey::P256(key) => Ok(key),
        DecodedMultikey::Secp256k1(_) | DecodedMultikey::Ed25519(_) => {
            Err(DidMultikeyError::UnsupportedMulticodec)
        }
    }
}

/// Strictly decode a single `verificationMethod` JSON object as an Ed25519 `Multikey`.
pub fn decode_ed25519_multikey_method(
    method: &Value,
    expected_controller: &str,
) -> Result<[u8; ED25519_PUBLIC_KEY_LEN]> {
    match decode_multikey_method(method, expected_controller)? {
        DecodedMultikey::Ed25519(key) => Ok(key),
        DecodedMultikey::P256(_) | DecodedMultikey::Secp256k1(_) => {
            Err(DidMultikeyError::UnsupportedMulticodec)
        }
    }
}

fn decode_multikey_method_with_controller(
    method: &Value,
    expected_controller: &str,
    normalize_controller: bool,
) -> Result<DecodedMultikey> {
    let controller = method
        .get("controller")
        .and_then(Value::as_str)
        .ok_or(DidMultikeyError::ControllerMismatch)?;
    let controller_matches = if normalize_controller {
        normalize_did(controller) == expected_controller
    } else {
        controller == expected_controller
    };
    if !controller_matches {
        return Err(DidMultikeyError::ControllerMismatch);
    }
    if method.get("type").and_then(Value::as_str) != Some(MULTIKEY_TYPE) {
        return Err(DidMultikeyError::InvalidMethodType);
    }
    let multibase_str = method
        .get("publicKeyMultibase")
        .and_then(Value::as_str)
        .ok_or(DidMultikeyError::MissingPublicKeyMultibase)?;
    decode_multikey(multibase_str)
}

fn resolve_fragment(expected_did: &str, fragment_or_kid: &str) -> Option<(String, String)> {
    let fragment = if let Some((prefix, frag)) = fragment_or_kid.split_once('#') {
        if !prefix.is_empty() && prefix != expected_did {
            return None;
        }
        format!("#{frag}")
    } else if fragment_or_kid.starts_with('#') {
        fragment_or_kid.to_owned()
    } else {
        format!("#{fragment_or_kid}")
    };
    let full_id = format!("{expected_did}{fragment}");
    Some((fragment, full_id))
}

fn method_matches(
    method_id: &str,
    selector: MethodSelector<'_>,
    resolved_fragment: Option<&(String, String)>,
) -> bool {
    match selector {
        MethodSelector::Exact(expected_id) => method_id == expected_id,
        MethodSelector::Fragment(_) => {
            if let Some((fragment, full_id)) = resolved_fragment {
                method_id == fragment || method_id == full_id
            } else {
                false
            }
        }
    }
}

/// Extract and strictly validate a single unique `Multikey` from a DID document.
///
/// Rejects missing or mismatched `doc["id"]`, missing `verificationMethod`,
/// missing or duplicate matching methods, controller mismatch, non-`Multikey` type,
/// non-`Base58Btc` encoding, invalid prefix/length, and invalid curve points.
pub fn extract_multikey(
    doc: &Value,
    expected_did: &str,
    selector: MethodSelector<'_>,
) -> Result<DecodedMultikey> {
    let _ = verify_document_owner(doc, Some(expected_did))?;
    let methods = doc
        .get("verificationMethod")
        .and_then(Value::as_array)
        .ok_or(DidMultikeyError::MissingVerificationMethods)?;
    let resolved_fragment = match selector {
        MethodSelector::Exact(_) => None,
        MethodSelector::Fragment(frag) => {
            Some(resolve_fragment(expected_did, frag).ok_or(DidMultikeyError::MethodNotFound)?)
        }
    };
    let mut matched: Option<&Value> = None;
    for method in methods {
        let Some(id) = method.get("id").and_then(Value::as_str) else {
            continue;
        };
        if method_matches(id, selector, resolved_fragment.as_ref()) {
            if matched.is_some() {
                return Err(DidMultikeyError::AmbiguousMethod);
            }
            matched = Some(method);
        }
    }
    let method = matched.ok_or(DidMultikeyError::MethodNotFound)?;
    decode_multikey_method(method, expected_did)
}

/// Extract and strictly validate a single unique compressed P-256 `Multikey` from a DID document.
pub fn extract_p256_multikey(
    doc: &Value,
    expected_did: &str,
    selector: MethodSelector<'_>,
) -> Result<[u8; P256_COMPRESSED_LEN]> {
    match extract_multikey(doc, expected_did, selector)? {
        DecodedMultikey::P256(key) => Ok(key),
        DecodedMultikey::Secp256k1(_) | DecodedMultikey::Ed25519(_) => {
            Err(DidMultikeyError::UnsupportedMulticodec)
        }
    }
}

/// Extract and strictly validate an Ed25519 `Multikey` from a DID document.
///
/// - Always requires `doc["id"]` to be present (and equal to `expected_did` if provided).
/// - When `fragment` is `Some(frag)`, requires a unique matching verification method and
///   returns the specific validation error if that method fails any check.
/// - When `fragment` is `None`, scans `verificationMethod` for a strictly valid Ed25519
///   `Multikey` controlled by `doc["id"]`, skipping non-Ed25519 methods.
pub fn extract_ed25519_multikey(
    doc: &Value,
    expected_did: Option<&str>,
    fragment: Option<&str>,
) -> Result<[u8; ED25519_PUBLIC_KEY_LEN]> {
    let doc_id = verify_document_owner(doc, expected_did)?;
    if let Some(frag) = fragment {
        return match extract_multikey(doc, doc_id, MethodSelector::Fragment(frag))? {
            DecodedMultikey::Ed25519(key) => Ok(key),
            DecodedMultikey::P256(_) | DecodedMultikey::Secp256k1(_) => {
                Err(DidMultikeyError::UnsupportedMulticodec)
            }
        };
    }
    let methods = doc
        .get("verificationMethod")
        .and_then(Value::as_array)
        .ok_or(DidMultikeyError::MissingVerificationMethods)?;
    for method in methods {
        if method.get("id").and_then(Value::as_str).is_none() {
            continue;
        }
        if let Ok(DecodedMultikey::Ed25519(key)) = decode_multikey_method(method, doc_id) {
            return Ok(key);
        }
    }
    Err(DidMultikeyError::MethodNotFound)
}

/// Extract all compressed P-256 `Multikey` verification methods whose `id` starts with `id_prefix`.
///
/// Enforces `doc["id"] == expected_did`, strict P-256 `Multikey` validation on every matching
/// method, and rejects duplicate matching IDs. When `require_all_ids` is `true`, any entry in
/// `verificationMethod` lacking a string `"id"` fails with [`DidMultikeyError::MissingMethodId`].
pub fn extract_p256_multikeys_by_prefix(
    doc: &Value,
    expected_did: &str,
    id_prefix: &str,
    require_all_ids: bool,
) -> Result<Vec<(String, [u8; P256_COMPRESSED_LEN])>> {
    let _ = verify_document_owner(doc, Some(expected_did))?;
    let methods = doc
        .get("verificationMethod")
        .and_then(Value::as_array)
        .ok_or(DidMultikeyError::MissingVerificationMethods)?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for method in methods {
        let Some(id) = method.get("id").and_then(Value::as_str) else {
            if require_all_ids {
                return Err(DidMultikeyError::MissingMethodId);
            }
            continue;
        };
        if !id.starts_with(id_prefix) {
            continue;
        }
        if !seen.insert(id.to_owned()) {
            return Err(DidMultikeyError::AmbiguousMethod);
        }
        let key = decode_p256_multikey_method(method, expected_did)?;
        out.push((id.to_owned(), key));
    }
    Ok(out)
}

/// Extract all compressed P-256 `Multikey` verification methods whose raw `id` satisfies `predicate`.
///
/// Enforces exact `doc["id"] == expected_did`, exact `controller == expected_did`,
/// `type == "Multikey"`, `Base58Btc`, P-256 SEC1 validation, and rejects duplicate matching IDs.
pub fn extract_p256_multikeys_where<F>(
    doc: &Value,
    expected_did: &str,
    mut predicate: F,
) -> Result<Vec<(String, [u8; P256_COMPRESSED_LEN])>>
where
    F: FnMut(&str) -> bool,
{
    let _ = verify_document_owner(doc, Some(expected_did))?;
    let methods = doc
        .get("verificationMethod")
        .and_then(Value::as_array)
        .ok_or(DidMultikeyError::MissingVerificationMethods)?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for method in methods {
        let Some(id) = method.get("id").and_then(Value::as_str) else {
            continue;
        };
        if !predicate(id) {
            continue;
        }
        if !seen.insert(id.to_owned()) {
            return Err(DidMultikeyError::AmbiguousMethod);
        }
        let key = decode_p256_multikey_method(method, expected_did)?;
        out.push((id.to_owned(), key));
    }
    Ok(out)
}

/// Extract all compressed P-256 `Multikey` verification methods matching `predicate`,
/// normalizing `expected_did`, `doc["id"]`, and `controller` with [`normalize_did`]
/// and expanding fragment-only method IDs (`#...`) against the normalized owner DID.
///
/// Still strictly requires `doc["id"]`, `controller`, `type == "Multikey"`, `Base58Btc`,
/// `[0x80, 0x24]` + 33-byte valid P-256 SEC1 point, and rejects duplicate normalized IDs.
pub fn extract_p256_multikeys_where_normalized<F>(
    doc: &Value,
    expected_did: &str,
    mut predicate: F,
) -> Result<Vec<(String, [u8; P256_COMPRESSED_LEN])>>
where
    F: FnMut(&str) -> bool,
{
    let base_did = normalize_did(expected_did);
    let doc_id = doc
        .get("id")
        .and_then(Value::as_str)
        .ok_or(DidMultikeyError::MissingDocumentId)?;
    if normalize_did(doc_id) != base_did {
        return Err(DidMultikeyError::DocumentOwnerMismatch);
    }
    let methods = doc
        .get("verificationMethod")
        .and_then(Value::as_array)
        .ok_or(DidMultikeyError::MissingVerificationMethods)?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for method in methods {
        let Some(raw_id) = method.get("id").and_then(Value::as_str) else {
            continue;
        };
        let full_id = if raw_id.starts_with('#') {
            format!("{base_did}{raw_id}")
        } else {
            raw_id.to_owned()
        };
        if !predicate(&full_id) {
            continue;
        }
        if !seen.insert(full_id.clone()) {
            return Err(DidMultikeyError::AmbiguousMethod);
        }
        let key = match decode_multikey_method_with_controller(method, base_did, true)? {
            DecodedMultikey::P256(k) => k,
            DecodedMultikey::Secp256k1(_) | DecodedMultikey::Ed25519(_) => {
                return Err(DidMultikeyError::UnsupportedMulticodec);
            }
        };
        out.push((full_id, key));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey as Ed25519SigningKey;
    use k256::ecdsa::SigningKey as K256SigningKey;
    use p256::ecdsa::SigningKey as P256SigningKey;
    use serde_json::json;

    const DID: &str = "did:web:example.com";

    fn p256_pub(seed: u8) -> [u8; 33] {
        let sk = P256SigningKey::from_slice(&[seed; 32]).unwrap();
        sk.verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap()
    }

    fn k256_pub(seed: u8) -> [u8; 33] {
        let sk = K256SigningKey::from_slice(&[seed; 32]).unwrap();
        sk.verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap()
    }

    fn ed25519_pub(seed: u8) -> [u8; 32] {
        let sk = Ed25519SigningKey::from_bytes(&[seed; 32]);
        sk.verifying_key().to_bytes()
    }

    fn encode_multikey(prefix: [u8; 2], key: &[u8], base: multibase::Base) -> String {
        let mut buf = Vec::with_capacity(2 + key.len());
        buf.extend_from_slice(&prefix);
        buf.extend_from_slice(key);
        multibase::encode(base, buf)
    }

    fn vm(id: &str, controller: &str, ty: &str, multibase_str: &str) -> Value {
        json!({
            "id": id,
            "controller": controller,
            "type": ty,
            "publicKeyMultibase": multibase_str,
        })
    }

    #[test]
    fn decodes_valid_p256_secp256k1_and_ed25519_multikeys() {
        let p256_key = p256_pub(1);
        let p256_mb = encode_multikey(MULTICODEC_P256_PUB, &p256_key, multibase::Base::Base58Btc);
        assert_eq!(decode_p256_multikey(&p256_mb), Ok(p256_key));
        assert_eq!(
            decode_multikey(&p256_mb),
            Ok(DecodedMultikey::P256(p256_key))
        );

        let k256_key = k256_pub(2);
        let k256_mb = encode_multikey(
            MULTICODEC_SECP256K1_PUB,
            &k256_key,
            multibase::Base::Base58Btc,
        );
        assert_eq!(decode_secp256k1_multikey(&k256_mb), Ok(k256_key));
        assert_eq!(
            decode_multikey(&k256_mb),
            Ok(DecodedMultikey::Secp256k1(k256_key))
        );

        let ed_key = ed25519_pub(3);
        let ed_mb = encode_multikey(MULTICODEC_ED25519_PUB, &ed_key, multibase::Base::Base58Btc);
        assert_eq!(decode_ed25519_multikey(&ed_mb), Ok(ed_key));
        assert_eq!(
            decode_multikey(&ed_mb),
            Ok(DecodedMultikey::Ed25519(ed_key))
        );
    }

    #[test]
    fn rejects_non_base58btc_encoding() {
        let p256_key = p256_pub(4);
        let b64 = encode_multikey(MULTICODEC_P256_PUB, &p256_key, multibase::Base::Base64Url);
        assert_eq!(
            decode_p256_multikey(&b64),
            Err(DidMultikeyError::InvalidMultibaseBase)
        );
        let b16 = encode_multikey(MULTICODEC_P256_PUB, &p256_key, multibase::Base::Base16Lower);
        assert_eq!(
            decode_p256_multikey(&b16),
            Err(DidMultikeyError::InvalidMultibaseBase)
        );
        assert_eq!(
            decode_multikey("not-valid-multibase!"),
            Err(DidMultikeyError::InvalidMultibase)
        );
    }

    #[test]
    fn rejects_wrong_prefix_and_wrong_length() {
        let p256_key = p256_pub(5);
        let bad_prefix = encode_multikey([0x99, 0x99], &p256_key, multibase::Base::Base58Btc);
        assert_eq!(
            decode_multikey(&bad_prefix),
            Err(DidMultikeyError::UnsupportedMulticodec)
        );

        let short_p256 = encode_multikey(
            MULTICODEC_P256_PUB,
            &p256_key[..32],
            multibase::Base::Base58Btc,
        );
        assert_eq!(
            decode_p256_multikey(&short_p256),
            Err(DidMultikeyError::InvalidKeyLength)
        );

        let long_p256 = encode_multikey(
            MULTICODEC_P256_PUB,
            &[&p256_key[..], &[0x00]].concat(),
            multibase::Base::Base58Btc,
        );
        assert_eq!(
            decode_p256_multikey(&long_p256),
            Err(DidMultikeyError::InvalidKeyLength)
        );

        let ed_mb = encode_multikey(
            MULTICODEC_ED25519_PUB,
            &ed25519_pub(6),
            multibase::Base::Base58Btc,
        );
        assert_eq!(
            decode_p256_multikey(&ed_mb),
            Err(DidMultikeyError::UnsupportedMulticodec)
        );
    }

    #[test]
    fn rejects_off_curve_points_for_p256_and_secp256k1() {
        // Construct guaranteed off-curve compressed SEC1 candidates (0x02 || 32 bytes).
        let mut off_p256 = [0u8; 33];
        off_p256[0] = 0x02;
        for byte in 0u8..=255 {
            off_p256[32] = byte;
            if P256VerifyingKey::from_sec1_bytes(&off_p256).is_err() {
                break;
            }
        }
        assert!(P256VerifyingKey::from_sec1_bytes(&off_p256).is_err());
        let mb_p256 = encode_multikey(MULTICODEC_P256_PUB, &off_p256, multibase::Base::Base58Btc);
        assert_eq!(
            decode_p256_multikey(&mb_p256),
            Err(DidMultikeyError::InvalidPublicKey)
        );

        let mut off_k256 = [0u8; 33];
        off_k256[0] = 0x02;
        for byte in 0u8..=255 {
            off_k256[32] = byte;
            if K256VerifyingKey::from_sec1_bytes(&off_k256).is_err() {
                break;
            }
        }
        assert!(K256VerifyingKey::from_sec1_bytes(&off_k256).is_err());
        let mb_k256 = encode_multikey(
            MULTICODEC_SECP256K1_PUB,
            &off_k256,
            multibase::Base::Base58Btc,
        );
        assert_eq!(
            decode_secp256k1_multikey(&mb_k256),
            Err(DidMultikeyError::InvalidPublicKey)
        );
    }

    #[test]
    fn enforces_document_id_controller_type_and_uniqueness() {
        let key = p256_pub(7);
        let mb = encode_multikey(MULTICODEC_P256_PUB, &key, multibase::Base::Base58Btc);
        let full_id = format!("{DID}#mls-receipt-1");

        // Valid exact and fragment lookup.
        let doc = json!({
            "id": DID,
            "verificationMethod": [vm(&full_id, DID, MULTIKEY_TYPE, &mb)],
        });
        assert_eq!(
            extract_p256_multikey(&doc, DID, MethodSelector::Exact(&full_id)),
            Ok(key)
        );
        assert_eq!(
            extract_p256_multikey(&doc, DID, MethodSelector::Fragment("#mls-receipt-1")),
            Ok(key)
        );
        assert_eq!(
            extract_p256_multikey(&doc, DID, MethodSelector::Fragment("mls-receipt-1")),
            Ok(key)
        );

        // Missing or mismatched document id.
        let no_id = json!({ "verificationMethod": [vm(&full_id, DID, MULTIKEY_TYPE, &mb)] });
        assert_eq!(
            extract_p256_multikey(&no_id, DID, MethodSelector::Exact(&full_id)),
            Err(DidMultikeyError::MissingDocumentId)
        );
        assert_eq!(
            extract_p256_multikey(
                &doc,
                "did:web:other.example",
                MethodSelector::Exact(&full_id)
            ),
            Err(DidMultikeyError::DocumentOwnerMismatch)
        );

        // Missing or mismatched controller.
        let bad_ctrl = json!({
            "id": DID,
            "verificationMethod": [vm(&full_id, "did:web:attacker.example", MULTIKEY_TYPE, &mb)],
        });
        assert_eq!(
            extract_p256_multikey(&bad_ctrl, DID, MethodSelector::Exact(&full_id)),
            Err(DidMultikeyError::ControllerMismatch)
        );
        let missing_ctrl = json!({
            "id": DID,
            "verificationMethod": [{
                "id": full_id,
                "type": MULTIKEY_TYPE,
                "publicKeyMultibase": mb,
            }],
        });
        assert_eq!(
            extract_p256_multikey(&missing_ctrl, DID, MethodSelector::Exact(&full_id)),
            Err(DidMultikeyError::ControllerMismatch)
        );

        // Wrong or missing type.
        let bad_type = json!({
            "id": DID,
            "verificationMethod": [vm(&full_id, DID, "EcdsaSecp256r1VerificationKey2019", &mb)],
        });
        assert_eq!(
            extract_p256_multikey(&bad_type, DID, MethodSelector::Exact(&full_id)),
            Err(DidMultikeyError::InvalidMethodType)
        );

        // Duplicate method ID rejected.
        let dup = json!({
            "id": DID,
            "verificationMethod": [
                vm(&full_id, DID, MULTIKEY_TYPE, &mb),
                vm(&full_id, DID, MULTIKEY_TYPE, &mb),
            ],
        });
        assert_eq!(
            extract_p256_multikey(&dup, DID, MethodSelector::Exact(&full_id)),
            Err(DidMultikeyError::AmbiguousMethod)
        );
    }

    #[test]
    fn prefix_and_normalized_collection_extractors() {
        let k1 = p256_pub(10);
        let k2 = p256_pub(11);
        let mb1 = encode_multikey(MULTICODEC_P256_PUB, &k1, multibase::Base::Base58Btc);
        let mb2 = encode_multikey(MULTICODEC_P256_PUB, &k2, multibase::Base::Base58Btc);

        let doc = json!({
            "id": format!("{DID}/"),
            "verificationMethod": [
                vm("#mls-receipt-1", &format!("{DID}/"), MULTIKEY_TYPE, &mb1),
                vm(&format!("{DID}#mls-receipt-2"), DID, MULTIKEY_TYPE, &mb2),
            ],
        });
        let extracted = extract_p256_multikeys_where_normalized(&doc, DID, |id| {
            crate::receipt::receipt_key_generation(DID, id).is_ok()
        })
        .unwrap();
        assert_eq!(
            extracted,
            vec![
                (format!("{DID}#mls-receipt-1"), k1),
                (format!("{DID}#mls-receipt-2"), k2),
            ]
        );

        let exact_doc = json!({
            "id": DID,
            "verificationMethod": [
                vm(&format!("{DID}#chat-request-receipt-a"), DID, MULTIKEY_TYPE, &mb1),
                vm(&format!("{DID}#atproto"), DID, MULTIKEY_TYPE, &mb2),
            ],
        });
        let by_prefix = extract_p256_multikeys_by_prefix(
            &exact_doc,
            DID,
            &format!("{DID}#chat-request-receipt-"),
            true,
        )
        .unwrap();
        assert_eq!(
            by_prefix,
            vec![(format!("{DID}#chat-request-receipt-a"), k1)]
        );
    }

    #[test]
    fn ed25519_extraction_with_and_without_fragment() {
        let p256_mb = encode_multikey(
            MULTICODEC_P256_PUB,
            &p256_pub(12),
            multibase::Base::Base58Btc,
        );
        let ed_key = ed25519_pub(13);
        let ed_mb = encode_multikey(MULTICODEC_ED25519_PUB, &ed_key, multibase::Base::Base58Btc);

        let doc = json!({
            "id": DID,
            "verificationMethod": [
                vm("#atproto", DID, MULTIKEY_TYPE, &p256_mb),
                vm("#labyrinth-witness-1", DID, MULTIKEY_TYPE, &ed_mb),
            ],
        });
        assert_eq!(
            extract_ed25519_multikey(&doc, Some(DID), Some("#labyrinth-witness-1")),
            Ok(ed_key)
        );
        assert_eq!(extract_ed25519_multikey(&doc, Some(DID), None), Ok(ed_key));
        assert_eq!(
            extract_ed25519_multikey(&doc, Some("did:web:wrong.example"), None),
            Err(DidMultikeyError::DocumentOwnerMismatch)
        );
    }
}
