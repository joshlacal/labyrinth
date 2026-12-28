# Recovery and Device Handoff

Partridge (`labyrinth`) provides four ways to bring encrypted history onto a device that has none.

| Situation | Method | What the user needs |
|---|---|---|
| All devices lost | Recovery code | The 40-character `GF(32)` code |
| All devices lost, on the same platform account | Passkey or platform keychain | Their WebAuthn passkey (`rpId`-bound PRF), or their iCloud Keychain / Android backup |
| Adding a device while another still works | Post-OAuth stateless QR handoff | Camera scan of the QR code displayed between the two signed-in devices |
| Adding a device without a camera | One-time code (`CPace + ML-KEM-768`) | A 6-digit code shown on the new device |

## Virtual devices

Each non-interactive recovery method is a **virtual device**: a full member of the account's epochs whose private keys are sealed in a *bundle* (`blue.catbird.partridge.virtualDevice`) in the personal mailbox Space (SPEC §6.2). The bundle holds the virtual device's XEdDSA key (`0x32` signature domain), its 96-byte Hawk secret (`X25519 || ML-KEM-768`), the epoch root at the time it was sealed and that epoch's number, each under `AES-256-DNDK-GCM` with its own AAD.

Restoring (SPEC §6.3) opens the bundle, forward-chains to the newest epoch the virtual device belongs to, checks that epoch against both directory sources (`CompositeDirectory`; or, for offline cold-restore decryption when `#labyrinth_witness` is unreachable, `CompositeDirectory::load_own_epoch_chain_offline_tolerant` against the recovery-authenticated root, `[CB-47]`, anchored in MLS clients via dual-proof `recoveryChainProof`), creates fresh physical device keys bound to the caller's chat device, and opens a new epoch including the new device. The bundle update, the new device, the new epoch and its member rows are written in one atomic `com.atproto.space.applyWrites`.

## Recovery codes (`GF(32)` elliptic-quadric cap & V3 hybrid-PQ share custody)

A code is 40 characters from a 32-symbol alphabet that avoids look-alikes (`B`, `G`, `I` and `O` map to `8`, `C`, `1` and `0`). It carries a version character, 34 characters of entropy (~170 bits) and 4 check characters constructed over an elliptic-quadric cap in $\mathrm{PG}(3, 32)$ that correct up to **three** typos or erasures (SPEC §6.1, [CB-12]).

- **Version 2** derives the bundle ID and key from the code alone (zero server custody).
- **Version 3** ("erasable") splits the key: part comes from the code, part from a random 32-byte share held by the account's standalone `#labyrinth_recovery` custodian (`labyrinth-recovery`, `[CB-48]`), pinned by an Ed25519-signed `RecoveryCustodianBinding` witnessed in `#labyrinth_witness` (never pinned to `#mls_ds`). On retrieval (`blue.catbird.partridge.getRecoveryShare`), the share is released sealed under the caller's single-use 1,216-byte **hybrid-PQ `X25519 + ML-KEM-768`** `recipientPublicKey` (`Rule I16`) only when the request presents a matching `fetchToken` within `MAX_BAD_ATTEMPTS` rate limits. If `labyrinth-recovery` has durably tombstoned (fsynced external tombstone journal) and deleted the share, the code alone can no longer open the bundle. A version-3 code without its share fails with `RecoveryShareUnavailable`; there is no code-only fallback.
- **Atomic publication and epoch advancement.** Both share-backed version-3 `create_recovery_code(Mechanism::Code)` and `create_passkey_recovery*` commit the new virtual device atomically by advancing the account's personal mailbox epoch (`E -> E + 1`). Consumers and tests that configure a share store (`set_recovery_shares(Some(_))`) must derive the next empty epoch slot from the committed `latest_epoch()` after setup (`latest_epoch() + 1`) rather than assuming the account remained at its pre-call epoch.

**What erasure does not do.** Deleting a version-3 share stops *future* derivations only. It does not revoke a share or key someone already copied, a bundle already decrypted, epoch roots already recovered, or devices already enrolled. Removing a device's membership still requires its own epoch rotation.

## Passkey and keychain

- **Passkey (WebAuthn PRF).** The code is stored next to the bundle, encrypted under a key derived from the passkey's `rpId`-bound PRF output ([CB-13]).
- **Platform keychain.** The code is stored in iCloud Keychain or Android Auto Backup.

Keychain and passkey bundles are marked **stale** 180 days after they were created or last used, judged by the client's clock. A stale bundle can still restore; the app is told to prompt for a replacement. Ordinary rotations exclude stale keychain and passkey bundles and report them. A client clock alone never deletes a bundle or removes a member ([CB-39]).

## Stateless QR handoff & 6-digit one-time codes

When an existing device is active:
- **Post-OAuth stateless QR Partridge handoff (`partridge-cutover-20261214`):** Transfers Partridge epoch access between two authenticated devices of the same DID using an ephemeral hybrid-PQ channel verified out of band by QR scan, with `PARTRIDGE-PROMOTE-V1:` `promotionSig` attestation.
- **6-digit one-time codes (SPEC §6.5, [CB-14]):** Runs **CPace** over Ristretto255/SHA-512 with an ephemeral **ML-KEM-768** encapsulation bound into the CPace associated data (3 attempts max), keeping the transferred epoch root post-quantum confidential (`I16`). The new device verifies the epoch against `CompositeDirectory` and atomically rotates to `E + 1`.

## Managing methods

`Labyrinth::list_recovery_methods` lists every bundle with its mechanism, creation and last-use time and staleness. `remove_recovery_method` asks the configured `#labyrinth_recovery` share store to delete a version-3 share (a refusal aborts), rotates the virtual device out, and deletes the bundle.
