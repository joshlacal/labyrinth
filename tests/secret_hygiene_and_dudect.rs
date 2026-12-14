//! Secret hygiene, Zeroize-on-Drop, Debug/Display redaction, and Reparaz et al.
//! `dudect` Welch's two-sample t-test constant-time verification for `labyrinth`.

use std::mem::MaybeUninit;
use std::ptr::{drop_in_place, read_volatile};

use labyrinth::aead::dndk_gcm;
use labyrinth::encoding::{kdf32, random};
use labyrinth::epoch::EpochSecret;
use labyrinth::hpke::X25519Secret;
use labyrinth::hpke::hawk::{
    HawkEncSecret, hawk_auth_keygen, hawk_decrypt, hawk_enc_keygen, hawk_encrypt,
};
use labyrinth::mek::Mek;
use labyrinth::message::{OwnerContent, OwnerMessage, SealedMessage, open_owner, open_sender};
use labyrinth::otc::{OneTimeCode, OtcSessionKey};
use labyrinth::recovery_code::RecoveryCode;
use labyrinth::recovery_share::RecoveryShare;
use labyrinth::sign::XSigningKey;
use labyrinth::virtual_device::VirtualDeviceRecord;
use zeroize::Zeroize;

// ---------------------------------------------------------------------------
// Reparaz et al. `dudect` online Welch's two-sample t-test
// ---------------------------------------------------------------------------

#[inline(always)]
fn read_timer_ticks() -> u64 {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let val: u64;
        core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) val, options(nostack, nomem));
        val
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        use std::time::Instant;
        static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let epoch = EPOCH.get_or_init(Instant::now);
        epoch.elapsed().as_nanos() as u64
    }
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_bit(&mut self) -> usize {
        (self.next_u64() & 1) as usize
    }
}

#[derive(Clone, Default)]
struct OnlineClassStats {
    n: f64,
    mean: f64,
    m2: f64,
}

impl OnlineClassStats {
    #[inline]
    fn push(&mut self, x: f64) {
        self.n += 1.0;
        let delta = x - self.mean;
        self.mean += delta / self.n;
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
    }

    fn variance(&self) -> f64 {
        if self.n > 1.0 {
            self.m2 / (self.n - 1.0)
        } else {
            0.0
        }
    }
}

#[derive(Clone, Default)]
struct WelchAccumulator {
    c0: OnlineClassStats,
    c1: OnlineClassStats,
}

impl WelchAccumulator {
    fn push(&mut self, class: usize, x: f64) {
        if class == 0 {
            self.c0.push(x);
        } else {
            self.c1.push(x);
        }
    }

    fn t_stat(&self) -> f64 {
        if self.c0.n < 10.0 || self.c1.n < 10.0 {
            return 0.0;
        }
        let s0 = self.c0.variance() / self.c0.n;
        let s1 = self.c1.variance() / self.c1.n;
        let denom = (s0 + s1).sqrt();
        if denom == 0.0 || !denom.is_finite() {
            0.0
        } else {
            (self.c0.mean - self.c1.mean) / denom
        }
    }
}

#[derive(Debug, Clone)]
struct DudectReport {
    name: &'static str,
    n0: usize,
    n1: usize,
    t_full: f64,
    max_abs_t_core: f64,
    max_abs_t_all: f64,
    cropped_t: Vec<(f64, f64)>,
}

/// Executes Reparaz et al. `dudect` online Welch's two-sample t-test over randomized
/// interleaved class-0 / class-1 invocations, computing both the uncropped `t_full` and
/// percentile-cropped t-statistics (90%, 75%, 50%, 25%, 10% cutoffs).
fn run_dudect<F0, F1>(
    name: &'static str,
    warmup_pairs: usize,
    calibration_samples: usize,
    total_samples: usize,
    seed: u64,
    mut class0: F0,
    mut class1: F1,
) -> DudectReport
where
    F0: FnMut(),
    F1: FnMut(),
{
    let mut rng = SplitMix64(seed);
    for _ in 0..warmup_pairs {
        if rng.next_bit() == 0 {
            class0();
            class1();
        } else {
            class1();
            class0();
        }
    }

    let mut cal_vals = Vec::with_capacity(calibration_samples);
    let mut cal_classes = Vec::with_capacity(calibration_samples);
    for _ in 0..calibration_samples {
        let cls = rng.next_bit();
        let t0 = read_timer_ticks();
        if cls == 0 {
            class0();
        } else {
            class1();
        }
        let t1 = read_timer_ticks();
        let dt = t1.saturating_sub(t0) as f64;
        cal_vals.push(dt);
        cal_classes.push(cls);
    }

    let mut sorted = cal_vals.clone();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let quantiles = [0.90_f64, 0.75, 0.50, 0.25, 0.10];
    let thresholds: Vec<(f64, f64)> = quantiles
        .iter()
        .map(|&q| {
            let idx = ((sorted.len() as f64) * q).floor() as usize;
            let idx = idx.min(sorted.len().saturating_sub(1));
            (q, sorted[idx])
        })
        .collect();

    let mut full = WelchAccumulator::default();
    let mut cropped: Vec<WelchAccumulator> = vec![WelchAccumulator::default(); thresholds.len()];

    for (&dt, &cls) in cal_vals.iter().zip(cal_classes.iter()) {
        full.push(cls, dt);
        for (i, &(_, limit)) in thresholds.iter().enumerate() {
            if dt <= limit {
                cropped[i].push(cls, dt);
            }
        }
    }

    for _ in calibration_samples..total_samples {
        let cls = rng.next_bit();
        let t0 = read_timer_ticks();
        if cls == 0 {
            class0();
        } else {
            class1();
        }
        let t1 = read_timer_ticks();
        let dt = t1.saturating_sub(t0) as f64;
        full.push(cls, dt);
        for (i, &(_, limit)) in thresholds.iter().enumerate() {
            if dt <= limit {
                cropped[i].push(cls, dt);
            }
        }
    }

    let t_full = full.t_stat();
    let mut max_abs_t_core = t_full.abs();
    let mut max_abs_t_all = t_full.abs();
    let mut cropped_t = Vec::with_capacity(thresholds.len());
    for ((q, _), acc) in thresholds.iter().zip(cropped.iter()) {
        let t = acc.t_stat();
        // Guard against Apple Silicon 24 MHz cntvct_el0 tick-quantization collapse where
        // cropped low percentiles land on <= 2 discrete integer ticks (variance < 1.0).
        if acc.c0.n >= 200.0
            && acc.c1.n >= 200.0
            && acc.c0.variance() >= 1.0
            && acc.c1.variance() >= 1.0
        {
            max_abs_t_all = max_abs_t_all.max(t.abs());
            if *q <= 0.50 {
                max_abs_t_core = max_abs_t_core.max(t.abs());
            }
        }
        cropped_t.push((*q, t));
    }

    let report = DudectReport {
        name,
        n0: full.c0.n as usize,
        n1: full.c1.n as usize,
        t_full,
        max_abs_t_core,
        max_abs_t_all,
        cropped_t,
    };
    println!(
        "[dudect][labyrinth] {}: n0={} n1={} t_full={:.4} max_|t|_core={:.4} max_|t|_all={:.4} cropped={:?}",
        report.name,
        report.n0,
        report.n1,
        report.t_full,
        report.max_abs_t_core,
        report.max_abs_t_all,
        report.cropped_t
    );
    report
}

const DUDECT_THRESHOLD: f64 = 4.5;

fn dudect_ci_enabled() -> bool {
    std::env::var("CATBIRD_RUN_DUDECT_CI").as_deref() == Ok("1")
}

/// When `CATBIRD_RUN_DUDECT_CI=1` (and in release mode), assert constant-time behavior
/// (`max |t|_core <= 4.5` across `t_full` and lower-50% Reparaz et al. noise-cropped
/// quantiles). Otherwise run one deterministic smoke invocation per class so normal
/// `cargo test` stays fast and flake-free.
fn assert_constant_time<F0, F1>(
    name: &'static str,
    warmup_pairs: usize,
    calibration_samples: usize,
    total_samples: usize,
    seed: u64,
    mut class0: F0,
    mut class1: F1,
) where
    F0: FnMut(),
    F1: FnMut(),
{
    if !dudect_ci_enabled() {
        class0();
        class1();
        return;
    }
    let r1 = run_dudect(
        name,
        warmup_pairs,
        calibration_samples,
        total_samples,
        seed,
        &mut class0,
        &mut class1,
    );
    if cfg!(not(debug_assertions)) && r1.max_abs_t_core > DUDECT_THRESHOLD {
        // Re-run once with fresh PRNG seed to rule out transient OS scheduler preemption.
        let r2 = run_dudect(
            name,
            warmup_pairs,
            calibration_samples,
            total_samples,
            seed ^ 0xA5A5_5A5A_F0F0_0F0F,
            &mut class0,
            &mut class1,
        );
        assert!(
            r2.max_abs_t_core <= DUDECT_THRESHOLD,
            "dudect detected potential timing leak in `{name}`: pass1 max|t|_core={:.4}, pass2 max|t|_core={:.4} (threshold={DUDECT_THRESHOLD})",
            r1.max_abs_t_core,
            r2.max_abs_t_core
        );
    }
}

#[test]
fn dudect_negative_control_detects_early_exit_leak() {
    let target = vec![0xA5u8; 4096];
    let mut early = target.clone();
    early[0] ^= 0x01;
    let mut late = target.clone();
    late[4095] ^= 0x01;

    // Deliberately non-constant-time early-exit comparison.
    #[inline(never)]
    fn vartime_eq(a: &[u8], b: &[u8]) -> bool {
        for i in 0..a.len() {
            if a[i] != b[i] {
                return false;
            }
        }
        true
    }

    if !dudect_ci_enabled() {
        assert!(vartime_eq(&target, &target));
        assert!(!vartime_eq(&target, &early));
        assert!(!vartime_eq(&target, &late));
        return;
    }

    let report = run_dudect(
        "negative_control_vartime_slice_eq_4096",
        250,
        2_000,
        10_000,
        0x1111_2222_3333_4444,
        || {
            for _ in 0..64 {
                std::hint::black_box(vartime_eq(
                    std::hint::black_box(&target),
                    std::hint::black_box(&early),
                ));
            }
        },
        || {
            for _ in 0..64 {
                std::hint::black_box(vartime_eq(
                    std::hint::black_box(&target),
                    std::hint::black_box(&late),
                ));
            }
        },
    );
    assert!(
        report.max_abs_t_all > 50.0,
        "dudect negative control must flag early-exit slice comparison (got t_full={:.4}, max|t|_all={:.4})",
        report.t_full,
        report.max_abs_t_all
    );
}

#[test]
fn dudect_labyrinth_recovery_code_and_kdf32() {
    let code_zero = RecoveryCode::from_entropy_symbols(&[0u8; 34]);
    let code_high = RecoveryCode::from_entropy_symbols(&[31u8; 34]);
    let did = "did:plc:dudectrecovery0000000000";

    assert_constant_time(
        "recovery_code::derive",
        300,
        3_000,
        20_000,
        0x2026_1213_0001,
        || {
            for _ in 0..16 {
                std::hint::black_box(
                    std::hint::black_box(&code_zero).derive(std::hint::black_box(did)),
                );
            }
        },
        || {
            for _ in 0..16 {
                std::hint::black_box(
                    std::hint::black_box(&code_high).derive(std::hint::black_box(did)),
                );
            }
        },
    );

    let mut ent_early = [17u8; 34];
    ent_early[0] ^= 1;
    let mut ent_late = [17u8; 34];
    ent_late[33] ^= 1;
    let code_base = RecoveryCode::from_entropy_symbols(&[17u8; 34]);
    let code_early = RecoveryCode::from_entropy_symbols(&ent_early);
    let code_late = RecoveryCode::from_entropy_symbols(&ent_late);

    assert_constant_time(
        "recovery_code::PartialEq_ct_eq",
        300,
        3_000,
        20_000,
        0x2026_1213_0002,
        || {
            let probe = std::hint::black_box(&code_early).clone();
            let probe = std::hint::black_box(&probe);
            for _ in 0..512 {
                std::hint::black_box(std::hint::black_box(&code_base) == probe);
            }
        },
        || {
            let probe = std::hint::black_box(&code_late).clone();
            let probe = std::hint::black_box(&probe);
            for _ in 0..512 {
                std::hint::black_box(std::hint::black_box(&code_base) == probe);
            }
        },
    );

    let ikm_low = [0x00u8; 32];
    let ikm_high = [0xFFu8; 32];
    let salt = [0x5Au8; 32];
    let info = b"catbird.labyrinth.dudect.kdf32";

    assert_constant_time(
        "encoding::kdf32",
        300,
        3_000,
        20_000,
        0x2026_1213_0003,
        || {
            for _ in 0..16 {
                std::hint::black_box(kdf32(
                    std::hint::black_box(&ikm_low),
                    Some(std::hint::black_box(&salt)),
                    std::hint::black_box(info),
                ));
            }
        },
        || {
            for _ in 0..16 {
                std::hint::black_box(kdf32(
                    std::hint::black_box(&ikm_high),
                    Some(std::hint::black_box(&salt)),
                    std::hint::black_box(info),
                ));
            }
        },
    );

    let otc_base = OneTimeCode::parse("123456").unwrap();
    let otc_early = OneTimeCode::parse("923456").unwrap();
    let otc_late = OneTimeCode::parse("123459").unwrap();
    assert_constant_time(
        "otc::OneTimeCode::PartialEq_ct_eq",
        300,
        3_000,
        20_000,
        0x2026_1213_0004,
        || {
            let probe = std::hint::black_box(&otc_early).clone();
            let probe = std::hint::black_box(&probe);
            for _ in 0..512 {
                std::hint::black_box(std::hint::black_box(&otc_base) == probe);
            }
        },
        || {
            let probe = std::hint::black_box(&otc_late).clone();
            let probe = std::hint::black_box(&probe);
            for _ in 0..512 {
                std::hint::black_box(std::hint::black_box(&otc_base) == probe);
            }
        },
    );
}

#[test]
fn dudect_labyrinth_hawk_decrypt_implicit_rejection_and_aead_tag() {
    let (recip_sec, recip_pub) = hawk_enc_keygen().unwrap();
    let (sender_sec, sender_pub) = hawk_auth_keygen().unwrap();
    let aad = b"catbird.labyrinth.dudect.hawk";
    let ct_valid = hawk_encrypt(&recip_pub, &sender_sec, &sender_pub, aad, &[0x42u8; 32]).unwrap();

    // Warm OnceLock decapsulation key cache before timing.
    assert_eq!(
        hawk_decrypt(&recip_pub, &recip_sec, &sender_pub, aad, &ct_valid).unwrap(),
        &[0x42u8; 32]
    );

    // Class 0: flip first byte of ML-KEM-768 ciphertext (implicit rejection -> random ss3 -> AEAD tag fail).
    let mut ct_kem_tamper = ct_valid.clone();
    ct_kem_tamper[33] ^= 0x01;
    // Class 1: valid ML-KEM-768 ciphertext, flip first byte of AES-256-GCM tag (AEAD tag fail).
    let mut ct_tag_tamper = ct_valid.clone();
    let tag_start = ct_tag_tamper.len() - 16;
    ct_tag_tamper[tag_start] ^= 0x01;

    assert!(hawk_decrypt(&recip_pub, &recip_sec, &sender_pub, aad, &ct_kem_tamper).is_err());
    assert!(hawk_decrypt(&recip_pub, &recip_sec, &sender_pub, aad, &ct_tag_tamper).is_err());

    assert_constant_time(
        "hpke::hawk::hawk_decrypt_mlkem_implicit_reject_vs_aead_tag",
        200,
        1_500,
        10_000,
        0x2026_1213_0005,
        || {
            let _ = std::hint::black_box(hawk_decrypt(
                std::hint::black_box(&recip_pub),
                std::hint::black_box(&recip_sec),
                std::hint::black_box(&sender_pub),
                std::hint::black_box(aad),
                std::hint::black_box(&ct_kem_tamper),
            ));
        },
        || {
            let _ = std::hint::black_box(hawk_decrypt(
                std::hint::black_box(&recip_pub),
                std::hint::black_box(&recip_sec),
                std::hint::black_box(&sender_pub),
                std::hint::black_box(aad),
                std::hint::black_box(&ct_tag_tamper),
            ));
        },
    );
}

#[test]
fn dudect_labyrinth_dndk_gcm_tag_and_kc_verification() {
    let key = [0x3Cu8; 32];
    let nonce = [0x7Au8; dndk_gcm::NONCE_LEN];
    let aad = b"dndk-gcm-dudect-aad";
    let pt = [0x99u8; 64];
    let blob = dndk_gcm::encrypt_with_nonce(&key, &nonce, aad, &pt).unwrap();

    // Subtest A: AES-GCM tag mismatch (with valid 32-byte KC): tag[0] vs tag[15].
    let tag_offset = blob.len() - dndk_gcm::KC_LEN - dndk_gcm::TAG_LEN;
    let mut blob_tag_early = blob.clone();
    blob_tag_early[tag_offset] ^= 0x01;
    let mut blob_tag_late = blob.clone();
    blob_tag_late[tag_offset + dndk_gcm::TAG_LEN - 1] ^= 0x01;

    assert_constant_time(
        "aead::dndk_gcm_gcm_tag_early_vs_late",
        300,
        3_000,
        20_000,
        0x2026_1213_0006,
        || {
            for _ in 0..16 {
                let _ = std::hint::black_box(dndk_gcm::decrypt_with_nonce(
                    std::hint::black_box(&key),
                    std::hint::black_box(&nonce),
                    std::hint::black_box(aad),
                    std::hint::black_box(&blob_tag_early),
                ));
            }
        },
        || {
            for _ in 0..16 {
                let _ = std::hint::black_box(dndk_gcm::decrypt_with_nonce(
                    std::hint::black_box(&key),
                    std::hint::black_box(&nonce),
                    std::hint::black_box(aad),
                    std::hint::black_box(&blob_tag_late),
                ));
            }
        },
    );

    // Subtest B: Key commitment mismatch: kc[0] vs kc[31].
    let kc_offset = blob.len() - dndk_gcm::KC_LEN;
    let mut blob_kc_early = blob.clone();
    blob_kc_early[kc_offset] ^= 0x01;
    let mut blob_kc_late = blob.clone();
    blob_kc_late[kc_offset + dndk_gcm::KC_LEN - 1] ^= 0x01;

    assert_constant_time(
        "aead::dndk_gcm_key_commit_early_vs_late",
        300,
        3_000,
        20_000,
        0x2026_1213_0007,
        || {
            for _ in 0..16 {
                let _ = std::hint::black_box(dndk_gcm::decrypt_with_nonce(
                    std::hint::black_box(&key),
                    std::hint::black_box(&nonce),
                    std::hint::black_box(aad),
                    std::hint::black_box(&blob_kc_early),
                ));
            }
        },
        || {
            for _ in 0..16 {
                let _ = std::hint::black_box(dndk_gcm::decrypt_with_nonce(
                    std::hint::black_box(&key),
                    std::hint::black_box(&nonce),
                    std::hint::black_box(aad),
                    std::hint::black_box(&blob_kc_late),
                ));
            }
        },
    );
}

// ---------------------------------------------------------------------------
// Zeroize-on-Drop memory scrubbing verification (`read_volatile`)
// ---------------------------------------------------------------------------

unsafe fn read_slot_bytes<T>(slot: &MaybeUninit<T>) -> Vec<u8> {
    let ptr = slot.as_ptr() as *const u8;
    let len = std::mem::size_of::<T>();
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(unsafe { read_volatile(ptr.add(i)) });
    }
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn zeroize_on_drop_scrubs_labyrinth_key_structs() {
    // 1. X25519Secret
    let x_canary = [0xA7u8; 32];
    let mut slot = MaybeUninit::new(X25519Secret::from_bytes(x_canary));
    unsafe {
        let before = read_slot_bytes(&slot);
        assert!(contains_subslice(&before, &x_canary));
        drop_in_place(slot.as_mut_ptr());
        let after = read_slot_bytes(&slot);
        assert!(!contains_subslice(&after, &x_canary));
        assert!(after.iter().all(|&b| b == 0));
    }

    // 2. HawkEncSecret (32-byte x25519 + 64-byte mlkem_seed)
    let mut hawk_canary = [0u8; 96];
    for (i, b) in hawk_canary.iter_mut().enumerate() {
        *b = 0x50u8.wrapping_add(i as u8);
    }
    let mut slot = MaybeUninit::new(HawkEncSecret::from_bytes(hawk_canary));
    unsafe {
        let before = read_slot_bytes(&slot);
        assert!(contains_subslice(&before, &hawk_canary[..32]));
        assert!(contains_subslice(&before, &hawk_canary[32..]));
        drop_in_place(slot.as_mut_ptr());
        let after = read_slot_bytes(&slot);
        assert!(!contains_subslice(&after, &hawk_canary[..32]));
        assert!(!contains_subslice(&after, &hawk_canary[32..]));
    }

    // 3. XSigningKey
    let sig_canary = [0xC3u8; 32];
    let mut slot = MaybeUninit::new(XSigningKey::from_bytes(sig_canary));
    unsafe {
        let before = read_slot_bytes(&slot);
        assert!(contains_subslice(&before, &sig_canary));
        drop_in_place(slot.as_mut_ptr());
        let after = read_slot_bytes(&slot);
        assert!(!contains_subslice(&after, &sig_canary));
    }

    // 4. RecoveryCode
    let code = RecoveryCode::generate().unwrap();
    let code_bytes: [u8; 40] = code.as_str().as_bytes().try_into().unwrap();
    let mut slot = MaybeUninit::new(code);
    unsafe {
        let before = read_slot_bytes(&slot);
        assert!(contains_subslice(&before, &code_bytes));
        drop_in_place(slot.as_mut_ptr());
        let after = read_slot_bytes(&slot);
        assert!(!contains_subslice(&after, &code_bytes));
        assert!(after.iter().all(|&b| b == 0));
    }

    // 5. RecoveryShare
    let share_canary = [0xE1u8; 32];
    let share = RecoveryShare::from_bytes(share_canary);
    let share_ptr = share.as_bytes().as_ptr();
    let mut slot = MaybeUninit::new(share);
    unsafe {
        let _ = share_ptr;
        let before = read_slot_bytes(&slot);
        assert!(contains_subslice(&before, &share_canary));
        drop_in_place(slot.as_mut_ptr());
        let after = read_slot_bytes(&slot);
        assert!(!contains_subslice(&after, &share_canary));
    }

    // 6. EpochSecret (root field)
    let root_canary = [0xD9u8; 32];
    let mut slot = MaybeUninit::new(EpochSecret::from_parts(7, "000000000007", root_canary));
    unsafe {
        let before = read_slot_bytes(&slot);
        assert!(contains_subslice(&before, &root_canary));
        drop_in_place(slot.as_mut_ptr());
        let after = read_slot_bytes(&slot);
        assert!(!contains_subslice(&after, &root_canary));
    }

    // 7. Mek (secret field)
    let mek_canary = [0xB4u8; 32];
    let mut slot = MaybeUninit::new(Mek::from_secret(
        zeroize::Zeroizing::new(mek_canary),
        [0x11; 32],
        labyrinth::mek::MekProvenance::Unsent,
    ));
    unsafe {
        let before = read_slot_bytes(&slot);
        assert!(contains_subslice(&before, &mek_canary));
        drop_in_place(slot.as_mut_ptr());
        let after = read_slot_bytes(&slot);
        assert!(!contains_subslice(&after, &mek_canary));
    }

    // 8. OneTimeCode + OtcSessionKey + Isk
    let otc = OneTimeCode::parse("739204").unwrap();
    let otc_bytes: [u8; 6] = otc.as_bytes().try_into().unwrap();
    let mut slot = MaybeUninit::new(otc);
    unsafe {
        let before = read_slot_bytes(&slot);
        assert!(contains_subslice(&before, &otc_bytes));
        drop_in_place(slot.as_mut_ptr());
        let after = read_slot_bytes(&slot);
        assert!(!contains_subslice(&after, &otc_bytes));
        assert!(after.iter().all(|&b| b == 0));
    }

    let mut otc_key: OtcSessionKey = {
        let otc = OneTimeCode::parse("112233").unwrap();
        let (init, msg) = labyrinth::otc::Initiator::start(&otc, "did:plc:otczeroize").unwrap();
        let mut resp = labyrinth::otc::Responder::new(otc, "did:plc:otczeroize");
        let (rmsg, resp_key) = resp.respond(&msg).unwrap();
        let init_key = init.finish(&rmsg).unwrap();
        assert_eq!(init_key, resp_key);
        init_key
    };
    let key_copy = *otc_key.as_bytes();
    assert_ne!(key_copy, [0u8; 32]);
    let mut otc_slot = MaybeUninit::new(otc_key.clone());
    unsafe {
        let before = read_slot_bytes(&otc_slot);
        assert!(contains_subslice(&before, &key_copy));
        drop_in_place(otc_slot.as_mut_ptr());
        let after = read_slot_bytes(&otc_slot);
        assert!(!contains_subslice(&after, &key_copy));
        assert!(after.iter().all(|&b| b == 0));
    }
    otc_key.zeroize();
    assert!(otc_key.as_bytes().iter().all(|&b| b == 0));

    // 9. dndk_gcm::Derived
    let derived = dndk_gcm::derive(true, &[0x71u8; 32], &[0x22u8; 24]).unwrap();
    let dk_copy = derived.derived_key;
    let kc_copy = derived.key_commit.unwrap();
    let mut slot = MaybeUninit::new(derived);
    unsafe {
        let before = read_slot_bytes(&slot);
        assert!(contains_subslice(&before, &dk_copy));
        assert!(contains_subslice(&before, &kc_copy));
        drop_in_place(slot.as_mut_ptr());
        let after = read_slot_bytes(&slot);
        assert!(!contains_subslice(&after, &dk_copy));
        assert!(!contains_subslice(&after, &kc_copy));
    }
}

// ---------------------------------------------------------------------------
// Debug / Display / Error Canary Leak Tests
// ---------------------------------------------------------------------------

fn assert_no_canary_leaks(context: &str, text: &str, canary_bytes: &[u8]) {
    use base64::Engine as _;
    let raw_str = String::from_utf8_lossy(canary_bytes);
    if canary_bytes.len() >= 8 && raw_str.is_ascii() {
        assert!(
            !text.contains(raw_str.as_ref()),
            "{context}: leaked raw ASCII canary in `{text}`"
        );
    }
    let hex_lower = hex::encode(canary_bytes);
    let hex_upper = hex_lower.to_uppercase();
    let b64_std = base64::engine::general_purpose::STANDARD.encode(canary_bytes);
    let b64_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(canary_bytes);
    for (kind, needle) in [
        ("hex_lower", hex_lower.as_str()),
        ("hex_upper", hex_upper.as_str()),
        ("b64_std", b64_std.as_str()),
        ("b64_url", b64_url.as_str()),
    ] {
        assert!(
            !text.contains(needle),
            "{context}: leaked {kind} canary in `{text}`"
        );
    }
}

#[test]
fn debug_display_and_error_paths_never_leak_labyrinth_canaries() {
    let mut canary_32 = [0u8; 32];
    random(&mut canary_32).unwrap();
    let mut canary_64 = [0u8; 64];
    random(&mut canary_64).unwrap();
    let ascii_canary = b"CANARY_LABYRINTH_SECRET_PLAINTEXT_9F4A2B1C8D7E6053";

    // 1. RecoveryCode Debug redaction & parse failure
    let code = RecoveryCode::generate().unwrap();
    let code_dbg = format!("{code:?}");
    assert_eq!(code_dbg, "RecoveryCode(<redacted>)");
    assert_no_canary_leaks("RecoveryCode::Debug", &code_dbg, code.as_str().as_bytes());
    let last = if code.as_str().ends_with('Z') {
        'A'
    } else {
        'Z'
    };
    let bad_code = format!("{}{last}", &code.as_str()[..39]);
    let parse_err = RecoveryCode::parse(&bad_code).unwrap_err();
    let parse_err_str = format!("{parse_err} | {parse_err:?}");
    assert_no_canary_leaks(
        "RecoveryCode::parse err",
        &parse_err_str,
        bad_code.as_bytes(),
    );

    // 2. RecoveryShare Debug redaction
    let share = RecoveryShare::from_bytes(canary_32);
    let share_dbg = format!("{share:?}");
    assert_eq!(share_dbg, "RecoveryShare(<redacted>)");
    assert_no_canary_leaks("RecoveryShare::Debug", &share_dbg, &canary_32);

    // 3. Mek Debug redaction
    let mek = Mek::from_secret(
        zeroize::Zeroizing::new(canary_32),
        [0x44; 32],
        labyrinth::mek::MekProvenance::Unsent,
    );
    let mek_dbg = format!("{mek:?}");
    assert_no_canary_leaks("Mek::Debug", &mek_dbg, &canary_32);

    // 4. EpochSecret Debug redaction
    let epoch = EpochSecret::from_parts(3, "000000000003", canary_32);
    let epoch_dbg = format!("{epoch:?}");
    assert_no_canary_leaks("EpochSecret::Debug", &epoch_dbg, &canary_32);

    // 5. OTC secret types Debug redaction
    let otc = OneTimeCode::parse("847291").unwrap();
    assert_eq!(format!("{otc:?}"), "OneTimeCode(<redacted>)");
    assert!(!format!("{otc:?}").contains("847291"));
    let (init, msg) = labyrinth::otc::Initiator::start(&otc, "did:plc:canaryotc").unwrap();
    let mut resp = labyrinth::otc::Responder::new(otc, "did:plc:canaryotc");
    let (rmsg, sess_key) = resp.respond(&msg).unwrap();
    let sess_dbg = format!("{sess_key:?}");
    assert_eq!(sess_dbg, "OtcSessionKey(<redacted>)");
    assert_no_canary_leaks("OtcSessionKey::Debug", &sess_dbg, sess_key.as_bytes());
    drop(init);
    drop(rmsg);

    // 6. OwnerContent Debug redaction
    let oc_frame = OwnerContent::Frame(ascii_canary.to_vec());
    let oc_committed = OwnerContent::CommittedFrame {
        frame_nonce: canary_32,
        frame: ascii_canary.to_vec(),
    };
    assert_no_canary_leaks(
        "OwnerContent::Frame",
        &format!("{oc_frame:?}"),
        ascii_canary,
    );
    assert_no_canary_leaks(
        "OwnerContent::CommittedFrame nonce",
        &format!("{oc_committed:?}"),
        &canary_32,
    );
    assert_no_canary_leaks(
        "OwnerContent::CommittedFrame body",
        &format!("{oc_committed:?}"),
        ascii_canary,
    );

    // 7. Failing AEAD, Hawk, open_owner, open_sender, VirtualDeviceRecord paths
    let bad_blob = vec![0xAAu8; 64];
    let dndk_err =
        dndk_gcm::decrypt_with_nonce(&canary_32, &[0x11; 24], ascii_canary, &bad_blob).unwrap_err();
    let dndk_err_s = format!("{dndk_err} | {dndk_err:?}");
    assert_no_canary_leaks("dndk_gcm err key", &dndk_err_s, &canary_32);
    assert_no_canary_leaks("dndk_gcm err aad", &dndk_err_s, ascii_canary);

    let (rsec, rpub) = hawk_enc_keygen().unwrap();
    let (_, spub) = hawk_auth_keygen().unwrap();
    let hawk_err = hawk_decrypt(&rpub, &rsec, &spub, ascii_canary, &bad_blob).unwrap_err();
    let hawk_err_s = format!("{hawk_err} | {hawk_err:?}");
    assert_no_canary_leaks("hawk_decrypt err aad", &hawk_err_s, ascii_canary);
    assert_no_canary_leaks("hawk_decrypt err secret", &hawk_err_s, &rsec.to_bytes());

    let bad_owner_msg = OwnerMessage {
        thread_id: "t".into(),
        message_id: "m".into(),
        seq: None,
        timestamp: 1,
        epoch_seq: 1,
        version: 5,
        encrypted: vec![0x02; 80],
        sequencer_receipt: None,
    };
    let owner_err = open_owner(&canary_32, &bad_owner_msg).unwrap_err();
    assert_no_canary_leaks(
        "open_owner err",
        &format!("{owner_err} | {owner_err:?}"),
        &canary_32,
    );

    let bad_sealed = SealedMessage {
        message_id: "m".into(),
        seq: None,
        timestamp: 1,
        mek_id: *mek.id(),
        sender_transport_pub: [0x22; 32],
        signed_enc_message: vec![0x55; 128],
        sequencer_receipt: None,
    };
    let sender_err = open_sender(&bad_sealed, "t", &mek).unwrap_err();
    assert_no_canary_leaks(
        "open_sender err",
        &format!("{sender_err} | {sender_err:?}"),
        &canary_32,
    );

    // 8. VirtualDeviceRecord unlock failure with canary code
    let wrong_code = RecoveryCode::generate().unwrap();
    let vd = VirtualDeviceRecord {
        vdevice_id: wrong_code.vdevice_id("did:plc:vdcanary"),
        public: labyrinth::device::DeviceSecrets::generate_virtual()
            .unwrap()
            .public()
            .clone(),
        encrypted_device_key_priv: vec![0x02; 105],
        encrypted_epoch_storage_key_priv: vec![0x02; 169],
        encrypted_epoch_root_key: vec![0x02; 105],
        encrypted_epoch_number: vec![0x02; 80],
        mechanism: labyrinth::virtual_device::Mechanism::Code,
        rp_id: None,
        bound_created_at: None,
        metadata_sig: None,
    };
    let share = labyrinth::recovery_share::RecoveryShare::generate().unwrap();
    let vd_err = match labyrinth::virtual_device::open_with_share(
        &vd,
        &wrong_code,
        Some(&share),
        "did:plc:vdcanary",
    ) {
        Ok(_) => panic!("expected virtual device open to fail"),
        Err(e) => e,
    };
    let vd_err_s = format!("{vd_err} | {vd_err:?}");
    assert_no_canary_leaks("vd unlock err", &vd_err_s, wrong_code.as_str().as_bytes());
    assert_no_canary_leaks("vd unlock err 64", &vd_err_s, &canary_64);
}
