use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// ATProto `$bytes` wrapper accepting padded/unpadded standard or URL-safe base64.
///
/// Serializes as `{ "$bytes": "<unpadded-standard-base64>" }` to preserve wire
/// compatibility with existing daemon callers, and decodes standard base64
/// (padded or unpadded) via [`labyrinth_protocol::atproto_bytes::decode_base64`]
/// with URL-safe base64 and raw-string fallbacks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AtBytes(pub Vec<u8>);

impl Serialize for AtBytes {
    fn serialize<S: Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Repr<'a> {
            #[serde(rename = "$bytes")]
            bytes: &'a str,
        }
        let encoded = STANDARD_NO_PAD.encode(&self.0);
        Repr { bytes: &encoded }.serialize(s)
    }
}

impl<'de> Deserialize<'de> for AtBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Obj {
                #[serde(rename = "$bytes")]
                bytes: String,
            },
            Raw(String),
        }
        let encoded = match Repr::deserialize(d)? {
            Repr::Obj { bytes } => bytes,
            Repr::Raw(s) => s,
        };
        let trimmed = encoded.trim();
        let decoded = labyrinth_protocol::atproto_bytes::decode_base64(trimmed)
            .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
            .or_else(|_| URL_SAFE.decode(trimmed))
            .map_err(|_| serde::de::Error::custom("invalid base64 in $bytes"))?;
        Ok(Self(decoded))
    }
}

#[cfg(test)]
mod tests {
    use super::AtBytes;
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

    #[test]
    fn serializes_as_unpadded_standard_atproto_bytes_object() {
        // 16-byte input produces padding under STANDARD (`==`) and no padding under STANDARD_NO_PAD.
        let bytes = [
            0xfb, 0xff, 0xfe, 0x01, 0x02, 0x03, 0x04, 0x05, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        let val = serde_json::to_value(AtBytes(bytes.to_vec())).unwrap();
        let b64 = val["$bytes"].as_str().unwrap();
        assert_eq!(b64, STANDARD_NO_PAD.encode(bytes));
        assert!(!b64.contains('='));
        // Compatible with labyrinth_protocol::atproto_bytes::decode_base64 as well.
        assert_eq!(
            labyrinth_protocol::atproto_bytes::decode_base64(b64).unwrap(),
            bytes
        );
    }

    #[test]
    fn deserializes_standard_url_safe_padded_unpadded_and_raw_strings() {
        let bytes = [0xfb, 0xff, 0xfe, 0xab, 0xcd, 0xef, 0x01];
        for encoded in [
            STANDARD_NO_PAD.encode(bytes),
            STANDARD.encode(bytes),
            URL_SAFE_NO_PAD.encode(bytes),
            URL_SAFE.encode(bytes),
        ] {
            let obj: AtBytes =
                serde_json::from_value(serde_json::json!({ "$bytes": format!(" {encoded} ") }))
                    .unwrap();
            assert_eq!(obj.0, bytes);

            let raw: AtBytes = serde_json::from_value(serde_json::json!(encoded)).unwrap();
            assert_eq!(raw.0, bytes);
        }
    }

    #[test]
    fn rejects_invalid_base64() {
        let err = serde_json::from_value::<AtBytes>(serde_json::json!({ "$bytes": "***" }));
        assert!(err.is_err());
    }
}
