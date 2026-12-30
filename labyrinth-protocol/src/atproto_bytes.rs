//! Shared serde module for AT Protocol `$bytes` values (`{ "$bytes": "<base64>" }`).
//!
//! Uses standard-alphabet base64 with `DecodePaddingMode::Indifferent` so both
//! unpadded `$bytes` (as written by the reference PDS) and padded `$bytes` are
//! accepted symmetrically across `labyrinth`, `mls-ds`, and `catbird-mls`,
//! while rejecting malformed excess `=` padding (such as `AA===`) and unknown
//! object fields.
//!
//! Binary (`!is_human_readable()`) serializers and deserializers (such as
//! DAG-CBOR) encode and decode raw byte strings directly.

use std::borrow::Cow;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use serde::de::Error as _;
use serde::ser::SerializeMap as _;
use serde::{Deserializer, Serializer};

/// Standard-alphabet base64 decoder that accepts padded or unpadded input.
///
/// Still enforces the standard base64 alphabet, valid lengths, canonical
/// padding bounds (rejecting excess `=` such as `AA===`), and zero trailing
/// bits in the final symbol.
const BYTES_DECODER: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// URL-safe base64 decoder with the same padding and trailing-bit checks,
/// scoped to [`decode_base64_lenient`] for legacy daemon compatibility.
const URL_SAFE_DECODER: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Decodes the base64 text of a `$bytes` value from any AT Protocol server.
pub fn decode_base64(text: &str) -> Result<Vec<u8>, base64::DecodeError> {
    BYTES_DECODER.decode(text)
}

/// Compatibility decoder for legacy daemon callers (`labyrinth-service-common::AtBytes`).
///
/// Trims surrounding whitespace, decodes standard base64 (padded or unpadded)
/// via [`decode_base64`], and falls back to URL-safe base64 (padded or
/// unpadded). Still rejects malformed excess `=` padding (e.g. `AA===`).
pub fn decode_base64_lenient(text: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let trimmed = text.trim();
    decode_base64(trimmed).or_else(|_| URL_SAFE_DECODER.decode(trimmed))
}

fn serialize_bytes_object<S: Serializer>(
    bytes: &[u8],
    serializer: S,
    padded: bool,
) -> Result<S::Ok, S::Error> {
    if !serializer.is_human_readable() {
        return serializer.serialize_bytes(bytes);
    }
    let mut map = serializer.serialize_map(Some(1))?;
    if !padded && bytes.len() <= 1536 {
        let mut stack_b64 = [0u8; 2048];
        let written = STANDARD_NO_PAD
            .encode_slice(bytes, &mut stack_b64)
            .expect("1536 bytes fit in 2048 base64 chars");
        let encoded =
            core::str::from_utf8(&stack_b64[..written]).expect("base64 alphabet is valid ASCII");
        map.serialize_entry("$bytes", encoded)?;
    } else if padded {
        map.serialize_entry("$bytes", &STANDARD.encode(bytes))?;
    } else {
        map.serialize_entry("$bytes", &STANDARD_NO_PAD.encode(bytes))?;
    }
    map.end()
}

fn deserialize_raw_bytes<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    struct RawBytesVisitor;
    impl<'de> serde::de::Visitor<'de> for RawBytesVisitor {
        type Value = Vec<u8>;
        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("a byte string")
        }
        fn visit_bytes<E>(self, v: &[u8]) -> Result<Vec<u8>, E> {
            Ok(v.to_vec())
        }
        fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
            Ok(v)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Vec<u8>, A::Error> {
            let mut out = Vec::with_capacity(a.size_hint().unwrap_or(0));
            while let Some(b) = a.next_element::<u8>()? {
                out.push(b);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_byte_buf(RawBytesVisitor)
}

fn visit_bytes_map<'de, M, F>(mut map: M, decode: F) -> Result<Vec<u8>, M::Error>
where
    M: serde::de::MapAccess<'de>,
    F: FnOnce(&str) -> Result<Vec<u8>, base64::DecodeError>,
{
    let mut raw_val: Option<Cow<'de, str>> = None;
    while let Some(key) = map.next_key::<Cow<'de, str>>()? {
        if key != "$bytes" {
            return Err(M::Error::unknown_field(&key, &["$bytes"]));
        }
        if raw_val.is_some() {
            return Err(M::Error::duplicate_field("$bytes"));
        }
        raw_val = Some(map.next_value()?);
    }
    let text = raw_val.ok_or_else(|| M::Error::missing_field("$bytes"))?;
    decode(&text).map_err(M::Error::custom)
}

/// Serializes bytes as `{ "$bytes": "<standard-base64>" }` for human-readable
/// formats (JSON) or raw CBOR/binary bytes when `!serializer.is_human_readable()`.
pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serialize_bytes_object(bytes, serializer, true)
}

/// Serializes bytes as `{ "$bytes": "<unpadded-standard-base64>" }` for
/// human-readable formats (JSON) or raw bytes when `!serializer.is_human_readable()`.
pub fn serialize_unpadded<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serialize_bytes_object(bytes, serializer, false)
}

/// Deserializes `{ "$bytes": "<base64>" }` with or without padding in
/// human-readable formats, or raw bytes when `!deserializer.is_human_readable()`.
///
/// Rejects unknown map fields, duplicate `$bytes` keys, and malformed excess
/// `=` padding.
pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    if !deserializer.is_human_readable() {
        return deserialize_raw_bytes(deserializer);
    }
    struct BytesObjectVisitor;
    impl<'de> serde::de::Visitor<'de> for BytesObjectVisitor {
        type Value = Vec<u8>;
        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("an ATProto $bytes object")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(self, map: M) -> Result<Vec<u8>, M::Error> {
            visit_bytes_map(map, decode_base64)
        }
    }
    deserializer.deserialize_map(BytesObjectVisitor)
}

/// Compatibility deserializer for legacy daemon callers (`labyrinth-service-common::AtBytes`).
///
/// Accepts `{ "$bytes": "<base64>" }` (rejecting unknown fields) or a bare JSON
/// string `"<base64>"`, decoding via [`decode_base64_lenient`]. In binary
/// (`!is_human_readable()`) formats, decodes raw bytes directly.
pub fn deserialize_lenient<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    if !deserializer.is_human_readable() {
        return deserialize_raw_bytes(deserializer);
    }
    struct LenientBytesVisitor;
    impl<'de> serde::de::Visitor<'de> for LenientBytesVisitor {
        type Value = Vec<u8>;
        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("an ATProto $bytes object or base64 string")
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Vec<u8>, E> {
            decode_base64_lenient(v).map_err(|_| E::custom("invalid base64 in $bytes"))
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(self, map: M) -> Result<Vec<u8>, M::Error> {
            visit_bytes_map(map, decode_base64_lenient)
        }
    }
    deserializer.deserialize_any(LenientBytesVisitor)
}

/// Serde module for optional AT Protocol bytes: `None -> null`,
/// `Some(bytes) -> { "$bytes": "<base64>" }` (or raw bytes in binary formats).
pub mod option {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    struct BytesSerialize<'a>(&'a [u8]);
    impl Serialize for BytesSerialize<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            super::serialize(self.0, serializer)
        }
    }

    struct BytesDeserialize(Vec<u8>);
    impl<'de> Deserialize<'de> for BytesDeserialize {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            super::deserialize(deserializer).map(Self)
        }
    }

    pub fn serialize<S>(bytes: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match bytes {
            None => serializer.serialize_none(),
            Some(b) => serializer.serialize_some(&BytesSerialize(b)),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<BytesDeserialize> = Option::deserialize(deserializer)?;
        Ok(opt.map(|b| b.0))
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct TestStruct {
        #[serde(with = "crate::atproto_bytes")]
        data: Vec<u8>,
    }

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct TestUnpaddedStruct {
        #[serde(
            serialize_with = "crate::atproto_bytes::serialize_unpadded",
            deserialize_with = "crate::atproto_bytes::deserialize"
        )]
        data: Vec<u8>,
    }

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct TestLenientStruct {
        #[serde(
            serialize_with = "crate::atproto_bytes::serialize_unpadded",
            deserialize_with = "crate::atproto_bytes::deserialize_lenient"
        )]
        data: Vec<u8>,
    }

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct TestOptionalStruct {
        #[serde(with = "crate::atproto_bytes::option")]
        #[serde(skip_serializing_if = "Option::is_none")]
        #[serde(default)]
        data: Option<Vec<u8>>,
    }

    #[test]
    fn test_deserialize() {
        let json = r#"{"data": {"$bytes": "SGVsbG8gV29ybGQ="}}"#;
        let result: TestStruct = serde_json::from_str(json).unwrap();
        assert_eq!(result.data, b"Hello World");
    }

    #[test]
    fn deserializes_unpadded_bytes_as_the_reference_pds_writes_them() {
        let json = r#"{"data": {"$bytes": "SGVsbG8gV29ybGQ"}}"#;
        let result: TestStruct = serde_json::from_str(json).unwrap();
        assert_eq!(result.data, b"Hello World");

        let optional: TestOptionalStruct = serde_json::from_str(json).unwrap();
        assert_eq!(optional.data, Some(b"Hello World".to_vec()));
    }

    #[test]
    fn a_thirty_two_byte_value_decodes_with_or_without_padding() {
        let bytes = [0xA5u8; 32];
        let padded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes);
        let unpadded =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, bytes);
        assert_eq!(padded.len(), 44);
        assert_eq!(unpadded.len(), 43);
        assert_eq!(crate::atproto_bytes::decode_base64(&padded).unwrap(), bytes);
        assert_eq!(
            crate::atproto_bytes::decode_base64(&unpadded).unwrap(),
            bytes
        );
    }

    #[test]
    fn rejects_text_that_is_not_base64_in_either_form() {
        for text in [
            "SGVsbG8*",
            "SGVsbG8gV29ybGQ==",
            "SGVsbG8gV29ybGR",
            "AA==AA==",
            "AA===",
            "AAE==",
        ] {
            assert!(
                crate::atproto_bytes::decode_base64(text).is_err(),
                "{text} must be refused"
            );
            assert!(
                crate::atproto_bytes::decode_base64_lenient(text).is_err(),
                "{text} must be refused by lenient decoder too"
            );
        }
    }

    #[test]
    fn rejects_unknown_and_duplicate_fields_in_bytes_object() {
        assert!(
            serde_json::from_str::<TestStruct>(r#"{"data": {"$bytes": "AA", "extra": 1}}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<TestOptionalStruct>(r#"{"data": {"$bytes": "AA", "extra": 1}}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<TestLenientStruct>(r#"{"data": {"$bytes": "AA", "extra": 1}}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<TestStruct>(r#"{"data": {"$bytes": "AA", "$bytes": "AA"}}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<TestStruct>(r#"{"data": {}}"#).is_err());
    }

    #[test]
    fn padding_may_be_absent_canonical_or_short() {
        for text in ["AA", "AA==", "AA="] {
            assert_eq!(
                crate::atproto_bytes::decode_base64(text).unwrap(),
                vec![0u8],
                "{text}"
            );
        }
    }

    #[test]
    fn test_serialize() {
        let test_struct = TestStruct {
            data: b"Hello World".to_vec(),
        };
        let json = serde_json::to_string(&test_struct).unwrap();
        assert!(json.contains(r#""$bytes""#));
        assert!(json.contains("SGVsbG8gV29ybGQ="));
    }

    #[test]
    fn test_serialize_unpadded_and_roundtrip() {
        let val = TestUnpaddedStruct {
            data: b"Hello World".to_vec(),
        };
        let json = serde_json::to_string(&val).unwrap();
        assert_eq!(json, r#"{"data":{"$bytes":"SGVsbG8gV29ybGQ"}}"#);
        assert!(!json.contains('='));
        let decoded: TestUnpaddedStruct = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, val);
    }

    #[test]
    fn test_binary_dagcbor_roundtrip() {
        let val = TestStruct {
            data: vec![0xde, 0xad, 0xbe, 0xef],
        };
        let cbor = serde_ipld_dagcbor::to_vec(&val).unwrap();
        // Binary serializer writes a CBOR byte string directly, not a {"$bytes": ...} map.
        assert!(!cbor.windows(6).any(|w| w == b"$bytes"));
        let decoded: TestStruct = serde_ipld_dagcbor::from_slice(&cbor).unwrap();
        assert_eq!(decoded, val);

        let opt_some = TestOptionalStruct {
            data: Some(vec![1, 2, 3]),
        };
        let opt_cbor = serde_ipld_dagcbor::to_vec(&opt_some).unwrap();
        assert!(!opt_cbor.windows(6).any(|w| w == b"$bytes"));
        let opt_dec: TestOptionalStruct = serde_ipld_dagcbor::from_slice(&opt_cbor).unwrap();
        assert_eq!(opt_dec, opt_some);

        let opt_none = TestOptionalStruct { data: None };
        let none_cbor = serde_ipld_dagcbor::to_vec(&opt_none).unwrap();
        let none_dec: TestOptionalStruct = serde_ipld_dagcbor::from_slice(&none_cbor).unwrap();
        assert_eq!(none_dec, opt_none);
    }

    #[test]
    fn test_lenient_accepts_url_safe_and_raw_strings() {
        let bytes = vec![0xfb, 0xff, 0xfe, 0xab, 0xcd, 0xef, 0x01];
        let url_safe_no_pad =
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &bytes);
        let url_safe = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE, &bytes);
        for encoded in [url_safe_no_pad, url_safe] {
            let from_obj: TestLenientStruct = serde_json::from_value(serde_json::json!({
                "data": { "$bytes": format!(" {encoded} ") }
            }))
            .unwrap();
            assert_eq!(from_obj.data, bytes);

            let from_raw: TestLenientStruct = serde_json::from_value(serde_json::json!({
                "data": encoded
            }))
            .unwrap();
            assert_eq!(from_raw.data, bytes);
        }
    }

    #[test]
    fn test_optional_deserialize_some() {
        let json = r#"{"data": {"$bytes": "SGVsbG8gV29ybGQ="}}"#;
        let result: TestOptionalStruct = serde_json::from_str(json).unwrap();
        assert_eq!(result.data, Some(b"Hello World".to_vec()));
    }

    #[test]
    fn test_optional_deserialize_null() {
        let json = r#"{"data": null}"#;
        let result: TestOptionalStruct = serde_json::from_str(json).unwrap();
        assert_eq!(result.data, None);
    }

    #[test]
    fn test_optional_deserialize_missing() {
        let json = r#"{}"#;
        let result: TestOptionalStruct = serde_json::from_str(json).unwrap();
        assert_eq!(result.data, None);
    }

    #[test]
    fn test_optional_serialize_some() {
        let test_struct = TestOptionalStruct {
            data: Some(b"Hello World".to_vec()),
        };
        let json = serde_json::to_string(&test_struct).unwrap();
        assert!(json.contains(r#""$bytes""#));
        assert!(json.contains("SGVsbG8gV29ybGQ="));
    }

    #[test]
    fn test_optional_serialize_none() {
        let test_struct = TestOptionalStruct { data: None };
        let json = serde_json::to_string(&test_struct).unwrap();
        assert_eq!(json, "{}");
    }

    #[test]
    fn test_optional_roundtrip() {
        let original = TestOptionalStruct {
            data: Some(b"Test Data".to_vec()),
        };
        let json = serde_json::to_string(&original).unwrap();
        let deserialized: TestOptionalStruct = serde_json::from_str(&json).unwrap();
        assert_eq!(original, deserialized);
    }
}
