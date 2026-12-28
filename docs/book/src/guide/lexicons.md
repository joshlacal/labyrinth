# Lexicons and records (`blue.catbird.partridge.*`)

Following the Partridge clean-slate cutover (`partridge-cutover-20261214`, PR `#30`), all active records and XRPC endpoints are defined as AT Protocol lexicons in [`PetrelCatbird/lexicons/blue/catbird/partridge/`](https://github.com/joshlacal/PetrelCatbird/tree/main/lexicons/blue/catbird/partridge) (`blue.catbird.partridge.*`), even while the Cargo workspace crates remain named `labyrinth*` pending the planned rename to `partridge`. `tests/lexicon_records.rs` validates every record the crate writes against them.

## Spaces

| Lexicon | Space |
|---|---|
| `blue.catbird.partridge.mailbox` | The personal mailbox Space type: `at:space/<did>/blue.catbird.partridge.mailbox/self` |
| `blue.catbird.partridge.conversation` | The owner-authority conversation Space shard type: one per writer per conversation generation (`at:space/{writerDid}/blue.catbird.partridge.conversation/{conversationId}-{generation}`, `CB-45`) |
| `blue.catbird.partridge.conversationPolicy` | The policy object a conversation Space carries |

## Records

| Record (`blue.catbird.partridge.*`) | Where it lives | What it holds |
|---|---|---|
| `device` | Personal mailbox | A Partridge/Labyrinth device's public keys (`HawkEncPublic` 1,216 B) and its MLS chat binding |
| `epoch` | Personal mailbox, 12-digit record key | One epoch's public keys, `membersHash`, head signatures and encrypted previous root |
| `epochMember` | Personal mailbox | One device's Hawk-HPKE-PSK encrypted share of an epoch's entropy |
| `virtualDevice` | Personal mailbox | A recovery bundle: mechanism, DNDK-GCM encrypted keys and epoch root |
| `otcSession` | Personal mailbox | A `CPace + ML-KEM-768` one-time-code enrollment exchange in progress |
| `ownerBatch` | Personal mailbox | Owner-mode archive copies and periodic checkpoints (`CB-45`) |
| `readState` | Personal mailbox, record key = conversation ID | Encrypted `MAX(readThroughSeq)` CRDT read position |
| `circleOwnerState` | Personal mailbox, record key = circle ID | Encrypted owner-approved member list and key-version state of one Circle |
| `mailboxKeys` | **Public** PDS repo (`self` + 12-digit epoch) | The account's current and historical `EpochPublic` heads, cross-checked with `#labyrinth_witness` |
| `mek` | Conversation shard, sender's repo | A MEK Hawk-HPKE encrypted to each recipient's mailbox key |
| `batch` | Conversation shard, sender's repo | v6 MLS-bound `AES-256-DNDK-GCM` sender/witness copies and encrypted control-seq markers (`#31`, `#32`) |
| `authorRedaction` | Conversation shard, author's repo | An immutable author-signed unsend (`CB-38`) |
| `attachmentManifest` | Conversation shard or personal mailbox | Ciphertext size and SHA-256 of an encrypted attachment blob |

[What the hosts can see](../overview/security-model.md#what-the-hosts-can-see) lists which fields of these records are plaintext.

## XRPC methods by decoupled service

- **`labyrinth-witness` (`#labyrinth_witness`):** `blue.catbird.partridge.{publishEpochHead,getEpochHead,purgeMailbox,publishCustodianBinding,getCustodianBinding}`.
- **`labyrinth-recovery` (`#labyrinth_recovery`):** `blue.catbird.partridge.{getRecoveryShareCapabilities,putRecoveryShare,getRecoveryShare,deleteRecoveryShare,listRecoveryShares}`.
- **`atproto-spacesd` (`#atproto_spaces`) & Spaces PDSes:** `com.atproto.space.*` (`applyWrites`, `getRecord`, `listRecords`, `deleteRecord`, `getRepo`, `listWriters`, `listSpaces`, `authorizeSpaceSync`, `registerCapability`, `revokeCapability`, `uploadBlob`, `getBlob`).
- **`mls-ds`** serves `blue.catbird.chat.*` and signs receipts. It still mounts transitional `blue.catbird.partridge.*` endpoints for compatible clients.

See [Decoupled service contracts](../reference/MLSDS_BACKEND.md) and [DECOUPLING_ARCHITECTURE.md](../../../DECOUPLING_ARCHITECTURE.md).
