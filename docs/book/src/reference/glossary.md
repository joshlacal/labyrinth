# Glossary

**`0xFF02` (`PartridgeEpochFloorExt`).** Private MLS leaf extension carrying a member's monotonic Partridge epoch floor, genesis ID, and `pk_hash` (`labyrinth-protocol/src/leaf_extension.rs`, `Workstream D` `#32`).

**Account.** One AT Protocol identity (a DID). It may have several devices.

**Archive commitment.** `HMAC-SHA256(frameNonce, frame)`, carried in the MLS AAD and the sequencer receipt, binding an archived frame to the message that was sent without revealing it.

**Attestation.** A chat device's Ed25519 signature over an epoch head ([CB-18]), promotion (`promotionSig`), or an archived message (the *original-sender attestation*).

**Batch.** A `blue.catbird.partridge.batch` record holding one or more v6 MLS-bound encrypted messages and control-seq markers in an owner-authority conversation shard.

**Chat device / transport key.** An install's MLS identity, registered with `mls-ds`. Its Ed25519 key is the *transport key* Partridge signs with.

**`CircleOwnerState`.** Encrypted multi-device CRDT record (`blue.catbird.partridge.circleOwnerState`) in the personal mailbox Space managing Catbird Circles membership and key versions via associative version-primary `(birth_ver, tombstone_rank, val)` semilattice merges (`#28`).

**`CompositeDirectory`.** The directory requiring the public PDS (`blue.catbird.partridge.mailboxKeys`) and `#labyrinth_witness` (`labyrinth-witness`) to agree on every epoch head for peers, enrollment, and rotation, with offline-tolerant own-chain verification on cold restore (`CB-47`).

**Conversation Space (shard).** The owner-authority AT Protocol Space `at:space/{writerDid}/blue.catbird.partridge.conversation/{conversationId}-{generation}` holding one writer's conversation archive (`CB-45`), hosted on that writer's PDS or `atproto-spacesd` (`CB-46`) and read via `catbird-space-read-cap+jwt`.

**DNDK-GCM.** `AES-256-DNDK-GCM`: AES-GCM with a derived nonce and derived key, giving a 24-byte nonce and key commitment. Suite byte `0x02`. Outbound committed archives use v6 MLS-bound AAD (`#32`).

**Epoch.** An account-wide key generation, opened on enrollment, rotation, revocation or restore.

**Epoch head.** A 32-byte commitment to an epoch's public keys, number, previous head and `membersHash`.

**Hard Shred (`VaultKeyTable`).** Explicit per-message cryptographic erasure by puncturing the GGM pseudorandom tree in `src/vault_key_table.rs` (`Workstream D`, `#32`).

**Hawk HPKE.** The hybrid key encapsulation used for secret-bearing archive steps: `X25519` combined with `ML-KEM-768`.

**`I13` / sequencer receipt.** The sequencer's ES256 signature (`{sequencerDid}#mls-receipt-N`) ordering one MLS entry and binding its archive commitment.

**`labyrinth-recovery`.** Standalone rate-limited, V3 hybrid-PQ-sealed (`X25519 + ML-KEM-768`) recovery-share custodian with an fsynced external tombstone journal (`#labyrinth_recovery`, `CB-48`).

**`labyrinth-witness`.** Standalone monotonic epoch-head and `RecoveryCustodianBinding` transparency witness (`#labyrinth_witness`, `CB-47`).

**Mailbox / personal mailbox Space.** The account's private Space (`at:space/<did>/blue.catbird.partridge.mailbox/self`), holding its devices, epochs, recovery bundles, owner archive, offline bindings, and CRDT state.

**MEK.** Message encryption key: a random key, scoped to one conversation and roster (`blue.catbird.partridge.mek`), from which per-message keys are derived.

**`mls-ds` (`#mls_ds`).** Catbird's MLS delivery service. Strictly orders live MLS entries and signs `I13` receipts, with zero Partridge/Labyrinth handlers or state (`CB-44`–`CB-48`).

**Owner batch / owner mode.** History an account encrypts into its own mailbox (`blue.catbird.partridge.ownerBatch`) for periodic checkpoints (`CB-45`) or after leaving/removal.

**Partridge (`blue.catbird.partridge.*`).** Active wire and AT Protocol lexicon namespace for Catbird's encrypted history backup and recovery system (currently implemented in the `labyrinth` workspace; planned crate/repo rename to `partridge`).

**Pin.** A device's record of the newest epoch head it has accepted for a peer.

**Roster.** The set of recipient epoch heads a MEK is addressed to.

**Sequencer.** The MLS delivery service (`#mls_ds`) for a conversation generation; offline `SequencerReceiptKeyBinding` entries survive sequencer outages and multi-DS migrations (`CB-44`).

**Space.** AT Protocol permissioned data hosted on a Spaces-capable PDS or `atproto-spacesd`.

**Virtual device.** A recovery method (`blue.catbird.partridge.virtualDevice`), modelled as an epoch member whose keys are sealed in a bundle.

**Witness copy.** Another member's stored copy of a message it received and verified.

**[CB-n].** A numbered Catbird profile decision in the [protocol profile](SPEC.md).
