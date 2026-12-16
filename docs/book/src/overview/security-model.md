# Security model

This page says what Partridge / Labyrinth (`labyrinth` workspace, wire namespace `blue.catbird.partridge.*`) is meant to protect, against whom, and what it leaves visible. Every claim points to the section of the [protocol profile](../reference/SPEC.md) that defines it. Where the protocol has a known weakness, it is listed here rather than left for a reader to find.

> Ships in **Catbird 1.0 (`CatbirdMLSCore v1.5.48`, `catbird-mls`, `catbird-mls-web`)** and has **not yet undergone an independent external audit**. Every workspace crate enforces `#![forbid(unsafe_code)]` and is exercised by unit, simulation, property (`PROPTEST_CASES=2000`), Quint ITF replay, Kani CBMC, Miri, `cargo-mutants`, and `dudect` verification suites.

## Goals

1. **Confidential history.** Archived messages, the keys that open them and the account's recovery material are readable only by the account's currently enrolled devices and its recovery methods, never by the servers that store them.
2. **Recoverable history.** A user who loses every device can restore history with a recovery method (a 40-character `GF(32)` recovery code, a WebAuthn passkey, or a platform keychain copy). A user who adds a device can enroll it from an existing one via post-OAuth stateless QR handoff or a 6-digit `CPace + ML-KEM-768` one-time code.
3. **Revocation & explicit Hard Shred.** Removing a device opens a new epoch that the removed device cannot reach, so it cannot read history archived afterwards; explicit Hard Shred (`Workstream D`, `#32`) punctures targeted per-message keys in the GGM `VaultKeyTable`.
4. **Membership boundaries.** A member removed from a conversation can't read what is archived after its removal, and a new member can't read what was archived before it joined.
5. **Authenticated, ordered, MLS-bound history.** Each archived message carries its original sender's Ed25519 signature, the sequencer's `I13` receipt, and v6 MLS-bound `AES-256-DNDK-GCM` AAD (`#32`), while encrypted control-seq markers (`#31`) account for non-message sequence numbers.

## Who we defend against

| Adversary | Assumed able to | Answer |
|---|---|---|
| A **Space host** (a PDS or `atproto-spacesd` storing a mailbox or a writer's conversation shard) | read every record it stores, withhold or replay records, serve stale data, plant records | Everything secret is encrypted and authenticated. Readers verify signatures, MACs and CIDs before trusting bytes; each device pins the newest writer revision it has seen and fails with `WriterRollback` on an older one. Missing shards trigger `missing_receipt_seqs` + `ownerBatch` gap rescue (`CB-45`). |
| **`mls-ds`** (`#mls_ds`) | see MLS delivery metadata, refuse service, sign `I13` receipts | Check whether the same operator also hosts Spaces, witnesses epoch heads or stores recovery shares. Archived `SequencerReceiptKeyBinding` and `MemberDeviceKeyBinding` entries let cold restore verify historical receipts offline even if `mls-ds` is dead or migrated (`CB-44`). |
| **Directory sources** (a PDS or `#labyrinth_witness`) | publish a different or older epoch head or custodian binding | `CompositeDirectory` requires exact agreement between the public PDS (`blue.catbird.partridge.mailboxKeys`) and `labyrinth-witness` for peers, enrollment, and rotation (`DirectoryFork` / `DirectoryIncomplete`), and active MLS groups enforce the `0xFF02` MLS leaf capability epoch floor (`Workstream D`, `#32`) even if a PDS and witness collude. Cold restore tolerates an unreachable witness via `load_own_epoch_chain_offline_tolerant` (`CB-47`). |
| A **removed device or member** | keep everything it had before removal | It keeps what it already decrypted. It cannot open epochs or MEKs created after its removal. |
| A **future quantum computer** | break X25519 and Ristretto255 discrete logs on recorded traffic | Every secret-bearing step — Hawk HPKE, Hawk HPKE PSK, `CPace + ML-KEM-768` OTC, and V3 recovery-share transit — uses hybrid `X25519 / Ristretto255 + ML-KEM-768` (`I16`, SPEC §10). |

**Out of scope.** A compromised device that is still enrolled; malware on the user's phone; a user who shares their recovery code. The protocol also does not hide *that* two accounts share a conversation from the Space hosts storing their shards (see below).

## What is encrypted

| Data | Protection | Spec |
|---|---|---|
| Message bodies (sender & witness copies) | Per-message key derived from a MEK (with GGM `VaultKeyTable` puncturable subkeys for Hard Shred); `AES-256-DNDK-GCM` with key commitment and v6 MLS-bound AAD; PADMÉ padding; Ed25519-signed by the sender's chat device | §7.2 |
| Message bodies (owner copies & checkpoints) | Per-epoch, per-thread key; `AES-256-DNDK-GCM`; PADMÉ padding | §7.1 |
| Control-seq markers | Encrypted inside conversation batches so non-message `I13` sequence slots verify without leaking control metadata | [Spaces](../reference/SPACE_CONVERSATIONS.md) |
| Message encryption keys (MEKs) | Hawk HPKE (`X25519 + ML-KEM-768`) to each recipient's mailbox key; AAD binds thread, roster and both epoch heads | §7.3 |
| Epoch entropy for each device | Hawk HPKE in PSK mode, keyed with the previous epoch's distribution key (`distPsk`) | §5.5 |
| Recovery bundles & V3 share transit | `AES-256-DNDK-GCM` under recovery-code key (plus 32-byte `#labyrinth_recovery` share sealed in transit under single-use 1,216-byte `X25519 + ML-KEM-768`) | §6.1–§6.2 |
| One-time-code enrollment payload | `CPace + ephemeral ML-KEM-768`, then `AES-256-DNDK-GCM` | §6.5 |
| Attachments | `AES-256-GCM` with a per-blob random key carried inside the encrypted message; checked by size and constant-time SHA-256 before decrypting | §8 |
| `ReadState` & `CircleOwnerState` CRDTs | `AES-256-DNDK-GCM` + PADMÉ under keys derived from the mailbox epoch root; associative version-primary `(birth_ver, tombstone_rank, val)` semilattice merge | [Spaces](../reference/SPACE_CONVERSATIONS.md) |

Every v1.1 object is pinned to the DNDK-GCM suite byte (`0x02`), so a backend can't relabel it as the weaker v1.0 construction (§3.1).

## What the hosts can see

Encryption hides content, not everything. This is what each party can observe.

**The account's PDS / `atproto-spacesd`, for its personal mailbox Space.**
- How many enrolled devices and recovery methods the account has, their public keys, and the recovery mechanism of each bundle (`code`, `keychain`, `passkey` or `otc`).
- When epochs rotate, and how many devices each epoch includes.
- For the owner archive: which conversation IDs the account archived, and each archived message's ID, timestamp, sequence number, epoch and (for receipt-committed copies) its sequencer receipt. The bodies are encrypted.
- Which conversations have synced `readState` and which Circles have `circleOwnerState` (record keys are conversation/circle IDs; payloads are encrypted).
- Write timing and record sizes.

**The host of a conversation shard** (and every current member holding `sk_space_read`).
- Which accounts write in the conversation (the writer DIDs), and the recipient DIDs and epoch heads listed on each `blue.catbird.partridge.mek` record (SPEC §10, "Membership enumeration"; inherited from the paper). Plaintext member lists are **not** uploaded to Space ACLs (`catbird-space-read-cap+jwt`, `CB-45`).
- Per archived message: its message ID, timestamp, sequence number, MEK ID, the sender's chat-device public key, and the sequencer receipt.
- The size of each batch and each attachment ciphertext, and an attachment's optional MIME type hint.
- That a message was unsent (`blue.catbird.partridge.authorRedaction` is visible; the message stays encrypted).

**The public PDS repo.** Publishing `blue.catbird.partridge.mailboxKeys` reveals that the account uses Partridge backup and when it rotates epochs ([CB-19]).

**`mls-ds` (`#mls_ds`).** Sees live MLS membership, encrypted MLS traffic, server timestamps, and the blinded `archiveCommitment` values it signs in `I13` receipts. When clients use the compatibility routes, the same service can see additional Space, witness and recovery metadata.

**`labyrinth-witness` (`#labyrinth_witness`).** Sees each account's public `EpochPublic` head chain and witnessed `RecoveryCustodianBinding` records (no message content or private keys).

**`labyrinth-recovery` (`#labyrinth_recovery`).** For version-3 recovery codes it stores one KEK-encrypted 32-byte share per recovery method, rate-limits wrong `fetchVerifier` attempts, and records deletions in an fsynced external tombstone journal. The share opens nothing without the recovery code.

## Residual limitations

- **Hidden newer epochs outside active MLS trees.** A backend controlling *both* the mailbox host and `#labyrinth_witness` can hide newer epochs on cold first contact outside an active MLS group ([CB-28]); inside active MLS groups, MLS leaf extension `0xFF02` enforces an MLS-signed Partridge epoch floor (`#32`).
- **Removed devices and old messages.** A message signed by a chat device that was later removed still verifies if an `I13` sequencer receipt orders it before removal ([CB-27], `CB-44`).
- **Legacy owner records.** Owner records of versions 0–4 authenticate thread and epoch but not message ID or timestamp; current writers emit version 5/6 MLS-bound encodings ([CB-37], `#32`).
- **Deletion vs. Hard Shred.** Unsend (`blue.catbird.partridge.authorRedaction`) is cooperative across peer shards, while explicit Hard Shred punctures local/vault `VaultKeyTable` subkeys; neither erases plaintext already decrypted and cached by another device. See [Deletion](deletion.md).
- **No continuous cross-member gossip on the sequencer.** Sequencer receipts hold `mls-ds` to what it signed, but members do not continuously gossip every receipt out of band.
- **Squatted epochs.** Planted records at `latest + 1` report `EpochSquatted` and can be cleared safely via `clear_squatted_epoch` when unanchored ([CB-40]).
- **Client state is secret.** `Labyrinth::export_state()` returns private keys, epoch roots, `VaultKeyTable` state, and MEKs ([CB-30]); store it only in SQLCipher or platform keychains.
- **Erasable recovery boundary.** Deleting a version-3 custodian share stops *future* derivations only (SPEC §6.1).

## Cryptographic primitives

| Use | Primitive |
|---|---|
| Symmetric encryption | `AES-256-DNDK-GCM` (key-committing, 24-byte nonce, v6 MLS-bound AAD); `AES-GCM-Extended` accepted only for v1.0 owner records |
| Forward per-message erasure | Puncturable GGM pseudorandom tree (`VaultKeyTable` explicit Hard Shred) |
| Key encapsulation | Hawk HPKE: `X25519 + ML-KEM-768` (FIPS 203), with PSK mode for epoch entropy; V3 hybrid-PQ share transit |
| Device and epoch signatures | XEdDSA over X25519 keys (`0x30` physical, `0x32` virtual, `0x31` auth) |
| Chat-device & capability signatures | Ed25519 (MLS chat device key, `promotionSig`, witness co-signatures, `catbird-space-read-cap+jwt`) |
| Sequencer receipts | ES256 (P-256), low-S (`{sequencerDid}#mls-receipt-N`) |
| Device-to-device enrollment | `CPace` over Ristretto255/SHA-512 + `ML-KEM-768` (6-digit OTC) and stateless QR hybrid-PQ handoff |
| KDF / MAC / hash | HKDF-SHA256, HMAC-SHA256, SHA-256, BLAKE3 |
| Recovery code ECC | 4 check symbols over `GF(32)` elliptic-quadric cap in $\mathrm{PG}(3, 32)$, corrects up to 3 typos/erasures |

Signatures are used only for online authentication; the profile does not claim post-quantum signatures.
