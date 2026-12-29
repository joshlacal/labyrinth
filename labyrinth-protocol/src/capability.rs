//! CB-45 domain-separated Ed25519 capability grants (`catbird-space-read-cap+jwt`)
//! for Partridge / Labyrinth conversation Spaces.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// HKDF-SHA256 salt for deterministic Space read capability derivation (`CB-45`).
pub const SPACE_READ_CAP_SALT: &[u8] = b"catbird.labyrinth.space-read-cap.v1";

/// HKDF-SHA256 salt for deterministic Partridge v2 per-era channel shard read
/// capability derivation (`Spec §7.2`).
pub const CHANNEL_ERA_READ_CAP_SALT: &[u8] = b"blue.catbird.partridge.era-read-cap.v2";

pub const SPACE_READ_CAP_TYP: &str = "catbird-space-read-cap+jwt";
pub const SPACE_READ_CAP_MAX_LIFETIME_SECS: i64 = 60;
const SPACE_READ_CAP_ALG: &str = "EdDSA";
const MAX_IAT_SKEW_SECS: i64 = 60;
const MAX_COMPACT_JWT_BYTES: usize = 16 * 1024;
const MAX_JTI_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceReadCapClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct CapJoseHeader {
    alg: String,
    typ: String,
    #[serde(default, skip_serializing)]
    jwk: Option<serde_json::Value>,
    #[serde(default, skip_serializing)]
    crit: Option<serde_json::Value>,
    #[serde(default, skip_serializing)]
    b64: Option<serde_json::Value>,
}

/// Deterministically derive the Ed25519 Space read capability keypair `(sk_seed, pk)`
/// from a thread/generation secret (`CB-45`), strictly domain-separated from MEK keys.
pub fn derive_space_read_capability(
    gen_secret: &[u8],
    conversation_id: &str,
    generation: u64,
) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(SPACE_READ_CAP_SALT), gen_secret);
    let info = format!("space-read-cap|conv={conversation_id}|gen={generation}");
    let mut sk_seed = [0u8; 32];
    hk.expand(info.as_bytes(), &mut sk_seed)
        .expect("32-byte HKDF output is valid");
    let signing_key = SigningKey::from_bytes(&sk_seed);
    let pk = signing_key.verifying_key().to_bytes();
    (sk_seed, pk)
}

/// Alias for [`derive_space_read_capability`].
pub fn derive_space_read_capability_keypair(
    gen_secret: &[u8],
    conversation_id: &str,
    generation: u64,
) -> ([u8; 32], [u8; 32]) {
    derive_space_read_capability(gen_secret, conversation_id, generation)
}

/// Canonical Partridge v2 per-era owner-authority conversation shard Space URI (`Spec §7.2`):
/// `at:space/{writer_did}/blue.catbird.partridge.conversation/{conversation_id}-{generation}-{era_id}`.
pub fn channel_era_space_uri(
    writer_did: &str,
    conversation_id: &str,
    generation: u64,
    era_id: u64,
) -> String {
    format!(
        "at:space/{writer_did}/blue.catbird.partridge.conversation/{conversation_id}-{generation}-{era_id}"
    )
}

/// Deterministically derive the Partridge v2 per-era Ed25519 Space read capability
/// keypair `(sk_seed, pk)` from `era_read_secret` (`Spec §7.1–§7.2`), strictly
/// domain-separated from Partridge v1 capabilities and from message keys.
pub fn derive_channel_era_read_capability(
    era_read_secret: &[u8; 32],
    conversation_id: &str,
    generation: u64,
    era_id: u64,
) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(CHANNEL_ERA_READ_CAP_SALT), era_read_secret);
    let info = format!("era-read-cap|conv={conversation_id}|gen={generation}|era={era_id}");
    let mut sk_seed = [0u8; 32];
    hk.expand(info.as_bytes(), &mut sk_seed)
        .expect("32-byte HKDF output is valid");
    let signing_key = SigningKey::from_bytes(&sk_seed);
    let pk = signing_key.verifying_key().to_bytes();
    (sk_seed, pk)
}

/// Mint a compact `EdDSA` JWS (`typ: "catbird-space-read-cap+jwt"`) signed by `sk_seed`.
pub fn mint_space_read_cap_jwt(
    sk_seed: &[u8; 32],
    claims: &SpaceReadCapClaims,
) -> core::result::Result<String, String> {
    validate_cap_claims(claims)?;
    let header = CapJoseHeader {
        alg: SPACE_READ_CAP_ALG.to_string(),
        typ: SPACE_READ_CAP_TYP.to_string(),
        jwk: None,
        crit: None,
        b64: None,
    };
    let hdr_b64 = BASE64URL
        .encode(serde_json::to_vec(&header).map_err(|e| format!("capability header encode: {e}"))?);
    let claims_b64 = BASE64URL
        .encode(serde_json::to_vec(claims).map_err(|e| format!("capability claims encode: {e}"))?);
    let signing_input = format!("{hdr_b64}.{claims_b64}");
    let signing_key = SigningKey::from_bytes(sk_seed);
    let sig_bytes = signing_key.sign(signing_input.as_bytes()).to_bytes();
    let sig_b64 = BASE64URL.encode(sig_bytes);
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Verify a `catbird-space-read-cap+jwt` compact JWS against `expected_pk`, `expected_aud`,
/// `expected_sub`, and `now_secs`.
pub fn verify_space_read_cap_jwt(
    token: &str,
    expected_pk: &[u8; 32],
    expected_aud: &str,
    expected_sub: &str,
    now_secs: i64,
) -> core::result::Result<SpaceReadCapClaims, String> {
    if token.is_empty() || token.len() > MAX_COMPACT_JWT_BYTES {
        return Err("empty or oversized capability JWT".into());
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err("capability JWT must have 3 non-empty dot-separated parts".into());
    }
    if parts[0].len() > 4096 || parts[1].len() > 4096 {
        return Err("capability JWT header or payload exceeds 4 KiB".into());
    }

    let hdr_bytes = BASE64URL
        .decode(parts[0])
        .map_err(|e| format!("invalid header base64url: {e}"))?;
    let payload_bytes = BASE64URL
        .decode(parts[1])
        .map_err(|e| format!("invalid payload base64url: {e}"))?;
    let sig_bytes = BASE64URL
        .decode(parts[2])
        .map_err(|e| format!("invalid signature base64url: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "capability JWT signature must be 64 raw bytes".to_string())?;

    let header: CapJoseHeader = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| format!("malformed capability JOSE header: {e}"))?;
    if header.jwk.is_some() || header.crit.is_some() || header.b64.is_some() {
        return Err("embedded jwk, crit, and b64 headers are forbidden".into());
    }
    if header.alg != SPACE_READ_CAP_ALG {
        return Err(format!(
            "unexpected capability alg {:?}, expected {SPACE_READ_CAP_ALG}",
            header.alg
        ));
    }
    if header.typ != SPACE_READ_CAP_TYP {
        return Err(format!(
            "unexpected capability typ {:?}, expected {SPACE_READ_CAP_TYP}",
            header.typ
        ));
    }

    let vk = VerifyingKey::from_bytes(expected_pk)
        .map_err(|e| format!("invalid Ed25519 capability public key: {e}"))?;
    let signature = Signature::from_bytes(&sig_arr);
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    vk.verify_strict(signing_input.as_bytes(), &signature)
        .map_err(|_| "capability JWT Ed25519 signature invalid".to_string())?;

    let claims: SpaceReadCapClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("malformed capability claims JSON: {e}"))?;
    validate_cap_claims(&claims)?;

    if expected_aud.is_empty() || claims.aud != expected_aud {
        return Err(format!(
            "capability aud {:?} != expected {:?}",
            claims.aud, expected_aud
        ));
    }
    if expected_sub.is_empty() || claims.sub != expected_sub {
        return Err(format!(
            "capability sub {:?} != expected {:?}",
            claims.sub, expected_sub
        ));
    }
    if claims.exp <= now_secs {
        return Err("capability JWT is expired".into());
    }
    if now_secs > 0 && claims.iat > now_secs.saturating_add(MAX_IAT_SKEW_SECS) {
        return Err("capability JWT iat is in the future beyond allowed skew".into());
    }

    Ok(claims)
}

fn validate_cap_claims(claims: &SpaceReadCapClaims) -> core::result::Result<(), String> {
    if claims.aud.is_empty() {
        return Err("capability aud must be non-empty".into());
    }
    if claims.sub.is_empty() {
        return Err("capability sub must be non-empty".into());
    }
    if claims.jti.is_empty()
        || claims.jti.len() > MAX_JTI_BYTES
        || claims.jti.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("capability jti must be non-empty printable ASCII <= 512 bytes".into());
    }
    if claims.iat < 0 || claims.exp <= claims.iat {
        return Err("capability JWT must have 0 <= iat < exp".into());
    }
    let lifetime = claims.exp - claims.iat;
    if lifetime > SPACE_READ_CAP_MAX_LIFETIME_SECS {
        return Err(format!(
            "capability lifetime {lifetime}s exceeds {SPACE_READ_CAP_MAX_LIFETIME_SECS}s"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SPACE: &str =
        "at:space/did:plc:alice00000000000000000000/blue.catbird.partridge.conversation/conv1-1";
    const TEST_AUD: &str = "did:web:spaces.example";
    const TEST_ISS: &str = "did:plc:bob0000000000000000000000";

    #[test]
    fn capability_jwt_roundtrip_and_rejects_bad_audience() {
        let (sk, pk) = derive_space_read_capability_keypair(&[0x42u8; 32], "conv1", 1);
        let claims = SpaceReadCapClaims {
            iss: TEST_ISS.to_string(),
            aud: TEST_AUD.to_string(),
            sub: TEST_SPACE.to_string(),
            jti: "jti-1".to_string(),
            iat: 1_700_000_000,
            exp: 1_700_000_060,
        };
        let jwt = mint_space_read_cap_jwt(&sk, &claims).unwrap();
        let verified =
            verify_space_read_cap_jwt(&jwt, &pk, TEST_AUD, TEST_SPACE, 1_700_000_010).unwrap();
        assert_eq!(verified, claims);
        assert!(
            verify_space_read_cap_jwt(
                &jwt,
                &pk,
                "did:web:other.example",
                TEST_SPACE,
                1_700_000_010
            )
            .is_err()
        );
    }

    #[test]
    fn channel_era_capability_is_domain_separated_across_eras_and_v1() {
        let secret = [0x77u8; 32];
        let conv = "11111111-2222-4333-8444-555555555555";
        let (v1_sk, v1_pk) = derive_space_read_capability(&secret, conv, 0);
        let (era0_sk, era0_pk) = derive_channel_era_read_capability(&secret, conv, 0, 0);
        let (era1_sk, era1_pk) = derive_channel_era_read_capability(&secret, conv, 0, 1);

        assert_ne!(v1_sk, era0_sk);
        assert_ne!(v1_pk, era0_pk);
        assert_ne!(era0_sk, era1_sk);
        assert_ne!(era0_pk, era1_pk);

        let uri0 = channel_era_space_uri("did:plc:alice0000000000000000000", conv, 0, 0);
        assert_eq!(
            uri0,
            format!(
                "at:space/did:plc:alice0000000000000000000/blue.catbird.partridge.conversation/{conv}-0-0"
            )
        );
    }
}
