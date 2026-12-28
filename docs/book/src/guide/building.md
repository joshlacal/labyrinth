# Building and testing

## Layout

`labyrinth` is a four-crate Cargo workspace (`edition = "2024"`, Rust **1.88 or newer**), with `#![forbid(unsafe_code)]` enforced across every library and binary target:

| Crate | Path | What it holds |
|---|---|---|
| `labyrinth` | repository root | Sans-I/O client (`Labyrinth`), `blue.catbird.partridge.*` records, store traits and memory/Space implementations, GGM `VaultKeyTable` Hard Shred, recovery, enrollment, deletion, and `CircleOwnerState` / `ReadState` CRDTs |
| `labyrinth-protocol` | `labyrinth-protocol/` | Zero-secrets verification & transit primitives: `EpochPublicHeader` chains + `promotionSig`, `I13` receipts, `0xFF02` MLS leaf extension codec, `SequencerReceiptKeyBinding`, `MemberDeviceKeyBinding`, `RecoveryCustodianBinding`, `derive_space_read_capability`, V3 hybrid-PQ share transit |
| `labyrinth-witness` | `labyrinth-witness/` | Standalone Axum + SQLite epoch-head and `RecoveryCustodianBinding` transparency witness (`#labyrinth_witness`, `CB-47`) |
| `labyrinth-recovery` | `labyrinth-recovery/` | Standalone Axum + SQLite + fsynced external-tombstone V3 hybrid-PQ recovery-share custodian (`#labyrinth_recovery`, `CB-48`) |

*(Note: Cargo package names remain `labyrinth*` pending the planned rename to `partridge`, while all active wire lexicons and XRPC routes use `blue.catbird.partridge.*`.)*

## Sibling checkouts

Clone `Petrel` and `catbird-atproto` next to `labyrinth/`. Use the revisions pinned in
[`.github/workflows/ci.yml`](https://github.com/joshlacal/labyrinth/blob/main/.github/workflows/ci.yml)
from the revision you are building.

```text
workspace/
├── Petrel/
├── catbird-atproto/
└── labyrinth/
```

`Petrel` (`petrel-spaces`, `petrel-crypto`) provides Space identifiers, CID verification, MACs, inventory hashing and signing keys.
The Petrel-backed `atproto-spaces` crate reads raw STAR records and verifies `catbird-space-read-cap+jwt` capability proofs.

## Tests & Deep Verification

```bash
cargo test --workspace --release      # release mode keeps ML-KEM and GF(32) recovery-code tests fast
cargo test --release --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --check
```

`space` is on by default (a no-op compatibility alias; Spaces-only storage is unconditional). `sim` and `plant_p16` exist only for fault-injection tests.

The suite includes:

- vectors for `AES-256-DNDK-GCM`, `CPace`, and v2/v3 recovery codes (`tests/dndk_gcm.rs`, `tests/cpace_vectors.rs`, `tests/recovery_code_vectors.rs`, `tests/recovery_code_v3.rs`, `tests/check_recovery_code_v3_vectors.py`);
- a lexicon validator checking every emitted record against `../PetrelCatbird/lexicons/blue/catbird/partridge/` (`tests/lexicon_records.rs`; set `PARTRIDGE_LEXICON_DIR` to use another copy);
- Workstream D (`0xFF02`, v6 MLS-bound AAD, GGM `VaultKeyTable` Hard Shred), control-seq markers, Partridge cutover, and 5-plane decoupling tests (`tests/workstream_d_vault_hardening.rs`, `tests/control_seq_markers.rs`, `tests/partridge_hardening.rs`, `tests/decoupling_core.rs`);
- `CircleOwnerState` CRDT state-machine, mixed-version, mutation-killer, and Quint ITF replay suites (`tests/proptest_owner_state_machine.rs`, `tests/mixed_version_owner_state_proptest.rs`, `tests/mutants_owner_state_killers.rs`, `tests/quint_itf_replay.rs`);
- end-to-end memory and personal-Space lifecycles (`tests/e2e_memory.rs`, `tests/e2e_space.rs`), adversarial backend checks (`tests/mek_tamper.rs`, `tests/rotation_audit.rs`, `tests/fault_lines.rs`, `tests/space_read_authentication.rs`), and constant-time `dudect` / secret-hygiene gates (`tests/secret_hygiene_and_dudect.rs`).

`.github/workflows/verification-deep.yml` runs Tier-2 verification: Kani CBMC proofs, Miri strict provenance, `cargo-mutants` (0 survivors), `PROPTEST_CASES=2000`, and macOS release `dudect` Welch t-tests.

### The live Space test

`tests/live_space_pds.rs` runs against a real PDS that serves `com.atproto.space.*`. It is ignored by default. Start the helper in `scripts/space-pds/` (`node start.mjs`), point `LABYRINTH_SPACE_PDS` at the session file it writes, and run the test with `--ignored`.

## WebAssembly

`labyrinth` and `labyrinth-protocol` build cleanly for `wasm32-unknown-unknown`. On `wasm32`, every store trait is `async_trait(?Send)` (`MaybeSend`/`MaybeSync` become empty), and randomness comes from the browser through `getrandom`'s `wasm_js` backend. `catbird-mls-web` consumes both directly in its dedicated worker.

## API documentation

```bash
cargo doc --no-deps -p labyrinth -p labyrinth-protocol -p labyrinth-witness -p labyrinth-recovery --open
```

The published copy is under [API reference](../reference/api.md).

## This book

The book is built with [mdBook](https://rust-lang.github.io/mdBook/) 0.4:

```bash
cargo install mdbook --version 0.4.52 --locked
mdbook serve docs/book
```

The reference chapters include `docs/*.md` directly, so editing `docs/SPEC.md`, `docs/SPACE_CONVERSATIONS.md`, or `docs/MLSDS_BACKEND.md` updates the book automatically.
