//! Encodings and KDF helpers (SPEC §2).

use base64::Engine as _;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};

/// Precomputed `sha256("minos encrypted backup protocol\n")` (SPEC §2, paper p.27).
pub const MINOS_SALT: [u8; 32] = [
    0x62, 0xb9, 0x88, 0x19, 0xba, 0xde, 0x10, 0x74, 0xe9, 0x0f, 0x97, 0x2d, 0x80, 0x88, 0x21, 0x0b,
    0xcb, 0xf8, 0x62, 0x29, 0xb0, 0xd1, 0x19, 0x0f, 0xb0, 0x96, 0x6a, 0x43, 0xb1, 0x43, 0x91, 0xf3,
];

/// `sha256("minos encrypted backup protocol\n")` (SPEC §2, paper p.27).
#[inline(always)]
pub const fn minos_salt() -> [u8; 32] {
    MINOS_SALT
}

/// Write lowercase ASCII hex of `bytes` directly into `dst` (`dst.len() == bytes.len() * 2`).
#[inline(always)]
pub(crate) fn hex_to_slice(bytes: &[u8], dst: &mut [u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    debug_assert_eq!(dst.len(), bytes.len() * 2);
    for (i, &b) in bytes.iter().enumerate() {
        dst[2 * i] = HEX[(b >> 4) as usize];
        dst[2 * i + 1] = HEX[(b & 0x0f) as usize];
    }
}

/// Append lowercase ASCII hex of `bytes` to `out`.
#[inline]
pub(crate) fn push_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    let start = out.len();
    out.resize(start + bytes.len() * 2, 0);
    hex_to_slice(bytes, &mut out[start..]);
}

/// Format `n` as ASCII decimal into a 20-byte stack buffer.
#[inline(always)]
pub(crate) fn fmt_u64_stack(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    if n == 0 {
        buf[19] = b'0';
        return &buf[19..];
    }
    let mut pos = 20;
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    &buf[pos..]
}

/// HKDF-SHA256 with `L = out.len()`. `salt = None` is HKDF's default salt.
///
/// # Panics
///
/// Panics if `out.len() > 255 * 32` (the HKDF-SHA256 output limit). Every
/// length used by the protocol is a small constant.
pub fn kdf(ikm: &[u8], salt: Option<&[u8]>, info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, out)
        .expect("HKDF-SHA256 output length must be at most 8160 bytes");
}

/// Convenience: 32-byte [`kdf`].
pub fn kdf32(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    kdf(ikm, salt, info, &mut out);
    out
}

/// `HMAC-SHA256(key, data)`; the paper writes this `mac(data, key)`.
pub fn mac(data: &[u8], key: &[u8]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any length");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// `SHA-256(data)`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// `SHA-512(data)`.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    use sha2::Digest;
    sha2::Sha512::digest(data).into()
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    ::hex::encode(bytes)
}

/// Standard padded Base64 of the decimal string of `n` (`3` → `"Mw=="`).
pub fn b64_decimal(n: u64) -> String {
    base64::engine::general_purpose::STANDARD.encode(n.to_string())
}

/// Fill `out` from the active deterministic [`with_random_hook`] if installed
/// on the current thread, or otherwise from the OS CSPRNG.
pub fn random(out: &mut [u8]) -> crate::Result<()> {
    let hook = RANDOM_HOOK.with(|slot| slot.borrow().clone());
    if let Some(fill) = hook {
        return fill(out);
    }
    getrandom::fill(out).map_err(|_| crate::Error::Rng)
}

/// Thread-safe byte filler callback used by [`with_random_hook`] for deterministic
/// simulation testing without altering production call sites.
pub type RandomFillHook = std::sync::Arc<dyn Fn(&mut [u8]) -> crate::Result<()> + Send + Sync>;

std::thread_local! {
    static RANDOM_HOOK: std::cell::RefCell<Option<RandomFillHook>> = const { std::cell::RefCell::new(None) };
}

/// Execute `f` with every [`random`] draw on the current thread routed through
/// `hook` instead of the OS CSPRNG. Restores any outer hook on return or unwind.
pub fn with_random_hook<T>(hook: RandomFillHook, f: impl FnOnce() -> T) -> T {
    struct RestoreGuard(Option<RandomFillHook>);
    impl Drop for RestoreGuard {
        fn drop(&mut self) {
            let prev = self.0.take();
            RANDOM_HOOK.with(|slot| {
                *slot.borrow_mut() = prev;
            });
        }
    }
    let prev = RANDOM_HOOK.with(|slot| slot.borrow_mut().replace(hook));
    let _guard = RestoreGuard(prev);
    f()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        ::hex::decode(s).unwrap()
    }

    #[test]
    fn minos_salt_is_sha256_of_label() {
        // Independently computed: printf 'minos encrypted backup protocol\n' | shasum -a 256
        assert_eq!(minos_salt(), sha256(b"minos encrypted backup protocol\n"));
        assert_ne!(minos_salt(), sha256(b"minos encrypted backup protocol"));
    }

    #[test]
    fn sha256_known_answer() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn hkdf_rfc5869_case_1() {
        let ikm = unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = unhex("000102030405060708090a0b0c");
        let info = unhex("f0f1f2f3f4f5f6f7f8f9");
        let mut okm = [0u8; 42];
        kdf(&ikm, Some(&salt), &info, &mut okm);
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn hkdf_rfc5869_case_3_null_salt() {
        // RFC 5869 A.3: zero-length salt and info. HKDF's default salt (HashLen zeros)
        // gives the same PRK as an empty salt.
        let ikm = unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let mut okm = [0u8; 42];
        kdf(&ikm, None, b"", &mut okm);
        assert_eq!(
            hex(&okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
        let mut okm2 = [0u8; 42];
        kdf(&ikm, Some(&[0u8; 32]), b"", &mut okm2);
        assert_eq!(okm, okm2);
    }

    #[test]
    fn kdf_split_is_prefix_consistent() {
        // [CB-4]: `(a, b) := kdf(..)` expands len(a)+len(b) and splits in order.
        let mut long = [0u8; 64];
        kdf(b"ikm", None, b"info", &mut long);
        assert_eq!(&long[..32], &kdf32(b"ikm", None, b"info"));
    }

    #[test]
    fn hmac_rfc4231_case_2() {
        assert_eq!(
            hex(&mac(b"what do ya want for nothing?", b"Jefe")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hex_is_lowercase() {
        assert_eq!(hex(&[0xAB, 0x01, 0xff]), "ab01ff");
        assert_eq!(hex(&[]), "");
    }

    #[test]
    fn b64_decimal_examples() {
        assert_eq!(b64_decimal(3), "Mw==");
        assert_eq!(b64_decimal(0), "MA==");
        assert_eq!(b64_decimal(10), "MTA=");
        assert_eq!(b64_decimal(123), "MTIz");
        assert_eq!(b64_decimal(u64::MAX), "MTg0NDY3NDQwNzM3MDk1NTE2MTU=");
    }

    #[test]
    fn random_fills_and_differs() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        random(&mut a).unwrap();
        random(&mut b).unwrap();
        assert_ne!(a, b);
        random(&mut []).unwrap();
    }

    #[test]
    fn with_random_hook_produces_deterministic_device_and_restores_os_rng() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let make_hook = |seed: u64| -> RandomFillHook {
            let ctr = AtomicU64::new(seed);
            std::sync::Arc::new(move |out: &mut [u8]| {
                for chunk in out.chunks_mut(32) {
                    let n = ctr.fetch_add(1, Ordering::SeqCst);
                    let block = sha256(&n.to_le_bytes());
                    chunk.copy_from_slice(&block[..chunk.len()]);
                }
                Ok(())
            })
        };

        let d1 =
            crate::device::DeviceSecrets::generate_physical_with_random(make_hook(77)).unwrap();
        let d2 =
            crate::device::DeviceSecrets::generate_physical_with_random(make_hook(77)).unwrap();
        let d3 =
            crate::device::DeviceSecrets::generate_physical_with_random(make_hook(78)).unwrap();
        assert_eq!(d1.public(), d2.public());
        assert_ne!(d1.public(), d3.public());

        let mut os_a = [0u8; 32];
        let mut os_b = [0u8; 32];
        random(&mut os_a).unwrap();
        random(&mut os_b).unwrap();
        assert_ne!(os_a, os_b);
    }
}
