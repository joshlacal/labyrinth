# Building and testing

## Layout

`labyrinth` is a four-crate Cargo workspace (`edition = "2024"`, Rust **1.88 or newer**), with `#![forbid(unsafe_code)]` enforced across every library and binary target:

| Crate | Path | What it holds |
|---|---|---|
| `labyrinth` | repository root | Sans-I/O client (`Labyrinth`), `blue.catbird.partridge.*` records, store traits and memory/Space implementations, GGM `VaultKeyTable` Hard Shred, recovery, enrollment, deletion, and `CircleOwnerState` / `ReadState` CRDTs |
| `labyrinth-protocol` | `labyrinth-protocol/` | Zero-secrets verification & transit primitives: `EpochPublicHeader` chains + `promotionSig`, `I13` receipts, `0xFF02` MLS leaf extension codec, `SequencerReceiptKeyBinding`, `MemberDeviceKeyBinding`, `RecoveryCustodianBinding`, V3 hybrid-PQ share transit |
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

`space` is on by default (a no-op compatibility alias; Spaces-only storage is unconditional). `sim` exists only for fault-injection tests.

The suite includes:

- vectors for `AES-256-DNDK-GCM`, `CPace`, and v2/v3 recovery codes (`tests/dndk_gcm.rs`, `tests/cpace_vectors.rs`, `tests/recovery_code_vectors.rs`, `tests/recovery_code_v3.rs`, `tests/check_recovery_code_v3_vectors.py`);
- a lexicon validator checking every emitted record against `../PetrelCatbird/lexicons/blue/catbird/partridge/` (`tests/lexicon_records.rs`; set `PARTRIDGE_LEXICON_DIR` to use another copy);
- Workstream D (`0xFF02`, v6 MLS-bound AAD, GGM `VaultKeyTable` Hard Shred), control-seq markers, Partridge cutover, and 5-plane decoupling tests (`tests/workstream_d_vault_hardening.rs`, `tests/control_seq_markers.rs`, `tests/partridge_hardening.rs`, `tests/decoupling_core.rs`);
- `CircleOwnerState` CRDT state-machine, mixed-version, mutation-killer, and Quint ITF replay suites (`tests/proptest_owner_state_machine.rs`, `tests/mixed_version_owner_state_proptest.rs`, `tests/mutants_owner_state_killers.rs`, `tests/quint_itf_replay.rs`);
- end-to-end memory and personal-Space lifecycles (`tests/e2e_memory.rs`, `tests/e2e_space.rs`), adversarial backend checks (`tests/mek_tamper.rs`, `tests/rotation_audit.rs`, `tests/fault_lines.rs`, `tests/space_read_authentication.rs`), and constant-time `dudect` / secret-hygiene gates (`tests/secret_hygiene_and_dudect.rs`).

`.github/workflows/verification-deep.yml` runs Tier-2 verification: Kani CBMC proofs, Miri strict provenance, `cargo-mutants` (0 survivors), `PROPTEST_CASES=2000`, and macOS release `dudect` Welch t-tests.

### The live Space test

The opt-in `tests/live_space_pds.rs` exercises mailbox creation, device enrollment, archive reads and recovery against a local personal data server (PDS). Use the [November 24 Spaces alpha](https://github.com/bluesky-social/atproto/tree/1f510f8e36a973f6fd055da349b586918805ae66) from `bluesky-social/atproto`. Its `createSpace` returns the `at:space/{did}/{type}/{key}` form that the mailbox uses. The November 12 revision returns a different URI and fails before the first archive write.

Start with an isolated copy of that revision. From its root, use Node 24 and the pinned pnpm version to build the test services.

```sh
pnpm install --frozen-lockfile
pnpm run build:tooling
pnpm --filter '@atproto/dev-env...' --workspace-concurrency=2 --if-present run prebuild
pnpm exec tsc --build packages/dev-env/tsconfig.build.json
pnpm --filter @atproto/oauth-provider-ui run build:ui
```

From the Labyrinth repository, set `ATPROTO_DIR` to the absolute path of that checkout. Start the helper in one terminal. It uses SQLite and creates four disposable accounts. Keep the session file private and outside the repository.

```sh
umask 077
export LABYRINTH_SPACE_PDS="$(mktemp -d)/sessions.json"
node scripts/space-pds/start.mjs "$ATPROTO_DIR" "$LABYRINTH_SPACE_PDS"
```

Once the helper prints its session path, set `LABYRINTH_SPACE_PDS` in a second terminal to that path. Run the test from the Labyrinth root.

```sh
cargo test --release --locked -p labyrinth --test live_space_pds -- --ignored --exact lifecycle_on_a_live_space_pds
```

Check that one test passed. Stop the helper with Ctrl-C after each run and start a fresh network before repeating the lifecycle. The default suite skips this test.


### The local Swan test

The separate `live_swan_space` target exercises the same four-account lifecycle through a disposable local Swan OAuth bridge. The bridge is an external test prerequisite. This repository does not start Swan or handle its OAuth credentials. Keep the reference server and Swan in separate runs.

Use fresh synthetic accounts named `alice`, `bob`, `carol` and `dave`, each with its own canonical mailbox Space. The bridge supplies the same JSON session shape as the reference helper, with these additional requirements.

- Set the top-level `fixture` field to `swan-disposable` and `pds` to the bridge URL under `http://127.0.0.1` with an explicit port.
- Each `accounts` entry supplies `did`, `space` and an opaque, single-run bridge selector in `accessJwt`. Keep the actual OAuth credentials in the bridge. Use only synthetic local accounts because the test purges Alice’s mailbox.
- The bridge must forward the provider’s status and response body unchanged. Set `LABYRINTH_SWAN_SPACE_PDS` to its private session file or pipe.

```sh
cargo test --release --locked -p labyrinth --test live_swan_space -- --ignored --exact lifecycle_on_a_local_swan_space
```

Check that one test passed and discard the disposable server. The Swan fixture requires HTTP 404 `SpaceNotFound` for both the cross-account listing and write. It checks that the owner can still read the same nonempty device records after each attempt. The upstream fixture still requires an empty list and a forbidden write at the store interface.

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
