# Deletion and Hard Shred

Deletion in Partridge (`labyrinth`) combines **cooperative redactions** across shared conversation shards (`[CB-38]`, SPEC §7.5) with **explicit Hard Shred** cryptographic key puncturing (`Workstream D`, `#32`).

| Operation | How it works | Who sees what |
|---|---|---|
| **Delete for me** | An encrypted owner-mode tombstone in the account's personal mailbox (`at:space/<did>/blue.catbird.partridge.mailbox/self`) | Every device of this account hides the message. Other members are unaffected. |
| **Unsend (cooperative)** | An immutable, author-signed `blue.catbird.partridge.authorRedaction` record in the author's owner-authority conversation shard. The original batch is never rewritten. | Readers hide every sender, witness and owner copy with the same authenticated original sender and message ID. That a message was unsent is visible to members and the Space host; its content stays encrypted. |
| **Explicit Hard Shred (`#32`)** | Punctures the targeted per-message derivation node in the GGM pseudorandom tree (`VaultKeyTable`, `src/vault_key_table.rs`) and wipes the parent secret | Cryptographically destroys this vault's ability to re-derive the punctured message key forward in time, even if encrypted batch blobs remain on disk or in Space storage. (Does not erase plaintext already decrypted and cached by another member.) |
| **Account deletion (others' view)** | When an account deletes its chat identity, the sequencer records a signed `accountDeletedEntry` in each affected conversation | Readers verify it against `{sequencerDid}#mls-receipt-N` and hide every copy attributed to that account unless its receipt orders it after the deletion. A copy without a receipt is hidden. |
| **Account deletion (own data)** | `purge_account` deletes the account's own conversation shard records (retaining redaction evidence peers need), raises `#labyrinth_witness` purge floors, retracts `blue.catbird.partridge.mailboxKeys`, and purges the personal mailbox | Local state and the personal mailbox are wiped. |
| **Edit** | A new message that references the old one in the chat frame | Both versions are stored; the client shows the edit. |

Ciphertext deleted from a Space host without local key puncturing may survive in that host's storage snapshots for their retention period.
