<!--
GENERATED FILE — do not edit by hand.
Produced by `bin/gen-docs` (crates/forklift/src/docgen.rs). CI and `bin/check` run
`bin/gen-docs --check`, which fails when this file is stale; run `bin/gen-docs` and commit
the result after a change that affects it (an error code, a command, alias or help line,
or a `--json` output struct).
-->

# Error codes and exit codes

Every `forklift` failure carries a stable `code` (in the `--json` error envelope) and the process exits with the matching deterministic status, so a script or an agent branches without parsing prose. `0` (success), `1`, `2` (`usage`), `130` (cancelled by the user) and `128`+n (killed by signal n) mean the same for every Lonic tool; every other number is Forklift's own. Both tables are generated from the single `ErrorCode` enum in `crates/forklift/src/output.rs` — see `docs/guide/cli.md` for how a script is meant to use them.

Exit code 17 is reserved for a future feature and is not yet assigned to any code.

| `code` | exit | Meaning |
|---|---|---|
| `error` | 1 | Anything without a more specific classification yet |
| `usage` | 2 | The command line could not be parsed (an unknown command, a missing or invalid argument) |
| `not_a_warehouse` | 3 | The command needs a warehouse; this directory is none |
| `conflict` | 4 | Changes to tracked files block the operation, which would write over them; nothing was changed |
| `diverged` | 5 | The local pallet and the remote's both hold parcels the other lacks; nothing was lifted or lowered |
| `warehouse_locked` | 6 | Another forklift process holds the warehouse lock |
| `store_locked` | 6 | Another forklift process is maintaining the warehouse's object store (a compaction, an eviction, a redaction's deletion or an index rebuild); run the command again once it finishes |
| `serve_locked` | 6 | Another forklift process holds the warehouse root's serve lock (a server serving it, or a gc, full repack or eviction); stop the server or let the operation finish, then run the command again |
| `out_of_scope` | 7 | A path argument is outside a scoped (sparse) bay's scope, or a read needs content the warehouse never fetched |
| `scope_path_type_changed` | 8 | A scoped bay's spine path flipped dir↔file; scope no longer valid |
| `sparse_workspace` | 9 | A whole-tree verb is not supported in a scoped (sparse) bay yet |
| `out_of_scope_conflict` | 10 | A scoped bay merge hit an out-of-scope entry changed on both sides |
| `non_origin_remote` | 11 | A partial (--only or --cache) warehouse was asked to talk to a remote other than its origin, or its origin record is missing or damaged |
| `narrow_unclean` | 12 | "forklift scope narrow" would delete a subtree that still holds uncommitted work |
| `scope_prune_blocked` | 13 | "forklift scope prune" would free a path a checkout still materializes |
| `chunked_transport_unsupported` | 14 | A chunked large file can't go into a bundle, or is being lifted to a remote that doesn't support chunking |
| `oversized_transport_unsupported` | 15 | An object predates the size limit and can't be sent to a remote or bundle |
| `commit_pagination_unsupported` | 16 | A lift needs a paginated commit (many objects) and the remote doesn't support it yet |
| `query_predicate_invalid` | 18 | A "forklift query" predicate is malformed or exceeds a fixed bound |
| `empty_history` | 19 | "forklift history" was asked to walk a pallet that has nothing stacked on it yet |
| `incomplete_load` | 20 | "forklift stack", "forklift park", "forklift consolidate", "forklift pick" or "forklift lower" refused because a "forklift load" or "forklift unload" that never finished cleanly is still recorded, or a command refused because an operation that rewrites the whole staging area was interrupted ("forklift heal" finishes or undoes it) |
| `durability_taint` | 21 | A durability taint could not be auto-healed (a vanished, unreadable, or corrupt path, or a torn taint record) |
| `trust_changed` | 22 | A remote's trust anchor is not the one this warehouse holds or the command named; the details carry its current value |
| `remote_protocol_violation` | 23 | A remote answered with something the protocol never produces; it is misbehaving or corrupt, and retrying gets the same answer |
| `meta_conflict` | 24 | A meta pallet changed differently on both sides at the same path; nothing was lifted for it, and "forklift lower --keep" resolves each named path |
| `staged_content_missing` | 25 | "forklift stack" or "forklift park" found a staged file whose content the object store no longer holds; no parcel was made |
| `behind` | 26 | Another bay or process moved the pallet past the parcel this bay stands on; nothing was moved, and "forklift shift" catches the bay up |
| `target_not_covered` | 27 | "forklift deliver" was aimed at a target holding changes the draft has not seen; consolidating the target into the draft comes first |
| `remote_ahead` | 28 | The remote's pallet holds parcels this warehouse has not lowered yet; "forklift lower" comes first |
| `pallet_not_found` | 29 | No pallet of that name exists in this warehouse (or, for "forklift lower", on the remote); "forklift lower <name>" brings in the remote's, "forklift pallet create <name>" creates a new one, "forklift pallet list --remote" lists the remote's |
| `clone_incomplete` | 30 | The directory holds a clone that has not finished; running the same "forklift clone" again resumes it and keeps what was fetched |
| `only_prefix_not_found` | 31 | A sparse clone's --only path is not a directory in the pallet on the remote |
| `staged_upload_discarded` | 32 | A lift's commit named an upload the remote no longer holds (discarded or never received); running the lift again uploads it afresh |
| `mirror_incomplete` | 33 | A mirror run left at least one pallet out of step with git; the others went through, and each failed pallet's message names its step |
| `history_unverified` | 34 | History about to be adopted as a pallet's does not verify against the trust anchor it was judged against (the one held here, or at first contact the one the remote serves); nothing was adopted |
| `pallet_deleted_on_remote` | 35 | The remote has the pallet only as a tombstone: it was deleted there, and the name stays reserved for that history; "forklift pallet restore <name> --remote" brings it back, "forklift lift --recreate" re-creates it from work that descends from it |
| `cache_miss` | 36 | A cache warehouse does not hold content the command reads, and could not reach its origin to fetch it; the command works once the origin can be reached |
| `origin_move_pending` | 37 | A move of a partial warehouse's origin has not finished; "forklift remote move <url>" finishes it, "forklift remote abort" abandons one that has not started rewriting |
| `origin_move_incomplete` | 38 | The server a partial warehouse's origin was to move to lacks content the warehouse relies on its origin to hold; the origin was left where it was, and copying the old server's warehouse to the new one, server-side, lets the move run again |
| `confirmation_required` | 39 | A destructive command had something to destroy (for lower, a resolution named theirs) and was run without its confirmation: --confirm, or for office accept-regenesis, --drop-office naming the office head it would drop. It showed what it would destroy, changed nothing, and running it again with that confirmation destroys it |
| `warehouse_format_older` | 40 | The warehouse is in an older format than this build reads; "forklift upgrade" moves it to this one |
| `warehouse_format_newer` | 41 | The warehouse is in a newer format than this build reads; update this binary |
| `warehouse_upgrade_incomplete` | 42 | An upgrade of the warehouse did not finish, and every other command refuses; "forklift upgrade" resumes it |
| `warehouse_upgrade_running` | 43 | Another process is upgrading the warehouse right now; run the command again once it finishes |
| `warehouse_lease_missing` | 44 | The warehouse's format lease file is missing and this user cannot create it; create it, or restore write access |
| `warehouse_in_use` | 45 | An upgrade found the warehouse open in another process; let it finish, then run the upgrade again |
| `head_not_materializable` | 46 | The remote's head of the pallet holds an entry named like the warehouse's metadata folder, so it cannot be checked out; nothing was changed |
| `merge_conflicts` | 47 | Lowering merged the remote's diverged head in, and the merge conflicts; the consolidation is left in progress |
| `redaction_blocked` | 48 | The object to redact is named by a meta pallet's history, which is never rewritten, so it cannot be removed; nothing was recorded |
| `content_redacted` | 49 | A pallet head would have named a file whose content is redacted, or a load, park, merge or pick would have brought it into the bay, and nothing was written; or a read needed content that a redaction applied in this warehouse removed |
| `head_names_content` | 50 | The object to redact is in a pallet head; take the file out of that head first. Nothing was recorded |
| `content_withheld` | 51 | The remote's host withholds content the command needed (a takedown, not a redaction), so the remote neither serves nor takes it, or refused to move a pallet whose new history names a withheld chunked file it cannot judge; a copy this warehouse holds is kept |
| `remote_history_incomplete` | 52 | The remote refused to move a pallet because part of the new head's history is absent there or unreadable, even after the lift negotiated and uploaded again; nothing moved |
| `ref_damaged` | 53 | A pallet ref is lost or damaged: its file holds no parcel hash, or it is missing while a checkout stands on that pallet, or the office pallet's ref is missing beside a held trust file. Nothing was changed; heal rebuilds a working pallet's ref from what the bays, the ref's own bytes and its copy still name, or lists what it found, and lower takes a missing office from a remote that holds it |
| `fetch_scope_damaged` | 54 | A sparse warehouse's fetch scope is lost or damaged, and heal could not rebuild it from the checkouts' scopes alone. Nothing was changed; heal --fetch-scope sets it, fetching what the history there lacks |
| `tombstones_damaged` | 55 | A served warehouse's record of its deleted pallets is lost or damaged (forklift-server's tombstone list or served mark, or a pallet item in an AWS head's table), so which deleted pallets' heads it keeps cannot be told. Nothing was changed, and no sweep that frees history starts there; its operator repairs it: with forklift-server tombstone repair while it is not served, or by restoring the item on the AWS head |
| `withheld_damaged` | 56 | A served warehouse's record of withheld content is lost or damaged, so what its head withholds cannot be told. Nothing was served or changed; its operator repairs it with forklift-server withhold repair while it is not served |
| `object_unreadable` | 57 | An object could not be read: no file holds it, its loose file is corrupt, or the only pack index that names it is damaged or has lost its data file. Nothing was changed; heal rebuilds a damaged index from its data file, or names what is lost when history still reaches it |
| `objects_lost` | 58 | Heal found objects the history or staged content reaches that no file holds, that only a corrupt loose file holds, or that only a pack index it could not rebuild names, and that heal could not store again from the working tree. Nothing was claimed repaired for them; unload the paths it names when only staged content reaches them, or else restore them from a backup or a copy that holds them |
| `sealed_damaged` | 59 | The sealed-object record, of the objects the warehouse holds by hash alone, does not parse. Nothing was changed; heal rebuilds it from the part before the damage, unless another version wrote it or a whole frame does not read |
| `unavailable_damaged` | 60 | The record of content the warehouse cannot get, left out because a remote's host withholds it, does not parse. Nothing was changed; heal rebuilds it from the entries that still read, unless a newer version wrote it |
| `origin_damaged` | 61 | The origin record, of the remote a partial warehouse was cloned from, does not parse or holds anything but one URL. Nothing was changed; remote move records it again, after checking that server holds what the warehouse lacks |
| `fetch_scope_stray` | 62 | A warehouse that is not sparse holds a fetch scope, which only a sparse warehouse is given, so what it fetched cannot be told. Nothing was changed; deleting the file ends it |
| `object_kind_mismatch` | 63 | The remote refused to move a pallet because the new head's history names an object as a kind it is not: a file entry's object is not a blob, or not a recipe at a chunked entry, or a recipe's chunk is not a chunk. The history is malformed and no upload changes it; nothing moved |
| `bay_position_damaged` | 64 | The bay's position, the pallet it stands on and the parcel its files stand on, is missing or does not parse. Nothing was changed; heal rebuilds it from its copy or from an interrupted operation, and otherwise lists the pallets for heal --position to put the bay on |
| `config_damaged` | 65 | A configuration file holds bytes that are not text or that TOML never allows, or it was cut short. Nothing was changed; in the warehouse's own file heal names what mending it would drop, and heal --config keeps every entry the damage provably spared, after setting the damaged bytes aside |
| `inventory_damaged` | 66 | The inventory metadata, the set of directories with staged content, does not parse, it is missing while the staging area still holds shards, or a link or folder stands in its place (remove it first). Nothing was changed; heal rebuilds it from the directories the working tree, the bay's base and an interrupted operation name, and heal --inventory writes it even when some staged shard matches none of them |
| `checkout_scope_damaged` | 67 | A checkout's scope, the paths it holds, is missing, does not parse, or names no path where one is required. Nothing was changed; heal restores it from the copy beside it when run in that checkout, and otherwise names heal --scope for the paths the checkout held |
| `merge_state_damaged` | 68 | A bay's record of the consolidation or pick in progress there, its state file or a consolidation's out-of-scope skeleton, is not a file, is not text, is cut short or garbled, does not match its digest, or is missing beside a consolidation. Nothing was changed; abort --keep-files run in that bay drops a damaged state file and leaves every file as it is, and abort abandons a merge whose skeleton is damaged |
| `trust_damaged` | 69 | The warehouse's trust file is missing while the office pallet is born or its copy stands, so trust was established and its anchor is gone, or what stands at its path is not a file, or it does not parse, or its version entry names an older version, which this version does not read, or it does not verify the office pallet while its copy does; beside a born office pallet a server's first serve also refuses with it a trust file that does not verify the office pallet while no copy does, and a copy that differs from the trust file, except a server's re-genesis standing in both files over the office head, which has its own code. Nothing was changed; heal restores it from its copy where the copy is usable, once whatever stands at its path that is not a file is moved aside. Where the trust file or its copy holds an anchor that does not verify the office, restore the warehouse from a backup, clone a client's warehouse again, or start in another folder, since nothing tells whether the anchor or the office changed; where nothing reads as an anchor, restore the trust file from a backup this version reads, or on a client move the trust file and its copy aside and lower from a remote you trust; where heal could not judge the two files, what kept it is said when heal runs |
| `signature_damaged` | 70 | A parcel's stored signature, in its sidecar or a signature table, cannot be read, does not parse, or names a format version this Forklift does not read, so what signed the parcel cannot be told. Restore the warehouse's objects from a backup, or clone it again from a remote that holds the parcel |
| `signature_missing` | 71 | A parcel stacked after trust was established carries no signature. A lost signature and a stripped one look alike, so the warehouse may have been tampered with |
| `undo_unfinished` | 72 | A stack, a park, a move to another pallet or head or a scope narrow met an undo that stopped before it finished: the bay stands where it stood before the undone operation, but the consolidation or pick that operation completed is not in progress again yet. The bay was not moved; running undo again finishes it and puts the merge back in progress |
| `reset_unvouched_head` | 73 | A lift would send this warehouse's trust reset to a remote holding a pallet head the reset is not found to vouch for, which would leave that head outside trust. Nothing was lifted; where a new clone of the remote verifies, a reset made there, with its pallets lowered, vouches for it |
| `redactions_applied_damaged` | 74 | The record of the redactions the warehouse applied, whose content is removed for good, does not parse. Nothing was changed; heal rebuilds it from the entries that still read and applies again each redaction whose content is gone, unless a newer version wrote it |

