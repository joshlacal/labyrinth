# Messages, MEKs and the archive

## Two ways to store a message

Partridge (`labyrinth`) stores history in two modes (SPEC §7).

**Sender mode (normal).** While an account is a member of a conversation, it archives the messages it sends into its own owner-authority conversation shard (`at:space/{writerDid}/blue.catbird.partridge.conversation/{conversationId}-{generation}`) on its PDS or `#atproto_spaces` sidecar (`CB-45`). Each message is encrypted once, under a key derived from a **message encryption key (MEK)** (with per-message puncturable subkeys managed via the GGM `VaultKeyTable` for explicit Hard Shred, `#32`), using key-committing **`AES-256-DNDK-GCM` with v6 MLS-bound AAD** (`#32`), and signed with the sender's chat-device key. The MEK itself is encrypted to every recipient account's current mailbox key and stored once (`blue.catbird.partridge.mek`), next to the message batches (`blue.catbird.partridge.batch`), in the sender's shard ([CB-15], [CB-21]).

**Owner mode (fallback & checkpoints).** When an account can no longer write to the conversation Space (because it left or was removed), or when writing periodic checkpoints (`CB-45`), it encrypts the history it holds into its **own personal mailbox** (`at:space/{did}/blue.catbird.partridge.mailbox/self`) under a per-epoch, per-thread key (§7.1). Only that account can read these copies.

## MEKs and rosters

A MEK is a random 32-byte key with an ID derived from the hash of its **roster**, the set of recipient epoch heads (§7.3). The roster is every Partridge-enrolled account currently in the MLS group, the sender included ([CB-16]).

- **Any roster change invalidates the cached MEK.** When someone is added or removed, or a member rotates epochs, the next message gets a new MEK. This stops a removed member from reading anything new, and a new member from reading anything archived before it joined.
- Each recipient's copy is Hawk-HPKE-encrypted with an AAD that binds the MEK ID, the roster hash, both parties' epoch heads and the thread ID ([CB-24]).
- Only the account that minted a MEK reuses it ([CB-42]). A device that is not yet enrolled can still distribute a *transport MEK*, authenticated by its chat key; only that device may reuse it ([CB-23]).

## Committed frames, v6 MLS-bound AAD, and control-seq markers (`I13`)

What gets archived is the canonical chat frame (`MLSMessagePayload` JSON) together with a random 32-byte `frameNonce`. When the message is sent, the MLS AAD and the sequencer's receipt bind `archiveCommitment = HMAC-SHA256(frameNonce, frame)`. The nonce travels only inside encrypted payloads, so the commitment reveals nothing about the frame. Under Workstream D (`#32`), v6 `AES-256-DNDK-GCM` AAD also binds the MLS group, epoch, and message coordinates directly into the archive ciphertext.

Every archived message carries two pieces of evidence:

- the **sequencer receipt**: an ES256 signature from the conversation's sequencer over the conversation, group, epoch, sender device, entry ID, archive commitment, sequence number and time. It names its exact verification method, `{sequencerDid}#mls-receipt-N`. It provides **order**, not sender identity;
- the **original-sender attestation**: the sender device's Ed25519 signature over its DID, device ID, transport key, thread ID, message ID and archive commitment. It provides **identity**.

Because `I13` sequence numbers advance on Commits and policy transitions as well as application messages, writers also archive encrypted **control-seq markers** (`#31`) so readers distinguish legitimate non-message `seq` slots from missing application messages (`missing_receipt_seqs`).

Clients persist epoch-scoped `SequencerReceiptKeyBinding` (including multi-DS migration ranges via `record_sequencer_migration`) and `MemberDeviceKeyBinding` records in `LBYS` state and encrypted mailbox metadata (`ThreadBindings`, `[CB-44]`), checking them before live directory lookups so historical receipts and sender attestations verify offline even if an earlier or current `mls-ds` is dead or retired.

## Witness copies

A member that received and verified another member's message may store a **witness copy** of the same frame, nonce, receipt and attestation in its own shard. That way history survives a sender removed before its device flushes its archive. A witness authenticates only *that it stored the copy*; original identity comes strictly from the sender's attestation. Copies merge only when every piece of evidence is byte-equal. A contradicting witness or a reused receipt goes to `ThreadHistory::rejected` and is never shown ([SPACE_CONVERSATIONS.md](../reference/SPACE_CONVERSATIONS.md)).

## Reading history

To read a committed message (SPEC §7.4), a client:

1. finds the MEK by its ID and opens it under the mailbox key of the epoch it was addressed to;
2. checks the v6 MLS-bound AAD fields against the record;
3. verifies the sequencer receipt against archived `SequencerReceiptKeyBinding` entries covering the message's epoch first (zero DS calls), falling back to live directory resolution only when no archived binding exists;
4. verifies the original-sender attestation against archived `MemberDeviceKeyBinding` entries first, falling back to live directory lookups only if absent;
5. opens the ciphertext, checks the archive commitment and removes the PADMÉ padding.

`load_thread` returns `ThreadHistory` with per-writer `shard_statuses` and `missing_receipt_seqs` (accounting for verified control-seq markers), merging verified `ownerBatch` copies whenever `space_readable == false`, conversation-Space batches have missing `I13` sequence gaps, or any peer shard is unreachable/quarantined (`CB-45`). `Labyrinth::checkpoint_thread_to_owner_mailbox` writes idempotent `ownerBatch` checkpoints, and `load_thread_page` returns history newest-first, one page at a time.

## Leaving and removal

- **Voluntary leave.** Before leaving, the client re-archives every copy it can read into owner batches in its personal mailbox, and copies its attachment manifests there. It deletes nothing from the conversation Space, because its records may be the only copy the remaining members have ([CB-22]).
- **Removal & unreachable peer shards.** When a Space starts refusing the account (`Forbidden`) or a verified MLS Commit removes this device, queued and locally cached messages fall back to owner batches before local conversation state is deleted. During multi-shard restore, an unreachable or offline peer shard is recorded in `shard_statuses`/`quarantined` and rescued from verified `ownerBatch` checkpoints rather than aborting the whole conversation (`CB-45`).

## Attachments

Attachment bytes are encrypted on the device with AES-256-GCM under a per-blob random key, which travels inside the encrypted message. The ciphertext (up to 128 MiB) is uploaded as a blob to the sender's PDS and recorded with a `blue.catbird.partridge.attachmentManifest` holding its size and SHA-256. A downloader checks both, in constant time, before decrypting (§8).
