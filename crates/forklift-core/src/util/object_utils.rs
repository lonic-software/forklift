use crate::builder::object::loose_object_builder::LooseObjectBuilder;
use crate::enums::dir_entry_type::DirEntryType;
use crate::enums::object::loose_object_version::LooseObjectVersion;
use crate::enums::object::parsed_object::ParsedObject;
use crate::enums::object_type::ObjectType;
use crate::globals;
use crate::model::blob::Blob;
use crate::model::chunk::Chunk;
use crate::model::parcel::Parcel;
use crate::model::recipe::{Recipe, RecipeChunk};
use crate::model::tree_item::TreeItem;
use crate::parser;
use crate::util::taint_utils::DurablePath;
use crate::util::{byte_utils, chunk_utils, fanout_utils, file_utils, whole_objects};
use std::io::{Read, Write};
use std::path::Path;

/// The largest *whole* object any store or bundle will accept on the way in — the write/import
/// ceiling that closes the max-object-size policy (DESIGN.html §9.4b, §5.0 row D item 7). After
/// chunking, the only object that can legitimately approach it is a big **tree** (a very large
/// single directory) or a big **recipe** (a very large chunked file's index): a blob is always
/// below the chunk threshold and a chunk is always at or below `MAX_CHUNK_BYTES`, so neither can
/// reach it.
///
/// It gates the way *in* only — [`store_object_bytes`] (import) and `LooseObject::store` (local
/// authorship) refuse an over-ceiling object, but no read path calls either, so a pre-existing
/// over-ceiling object authored before this policy stays fully readable and an old store never
/// bricks. No import admits one any more: the bundle importer refuses a record declaring more
/// before reading it.
pub const MAX_OBJECT_BYTES: usize = 64 * 1024 * 1024;

/// The largest object the bundle importer ([`crate::util::bundle_utils`]) buffers whole before it
/// switches to the streaming store path. At or below it a bundle record is read into memory and
/// stored via [`store_object_bytes`] (memory bounded by this size); above it,
/// [`store_object_stream`] hashes and compresses it to a temp file without ever holding it whole.
/// It is `MAX_CHUNK_BYTES` so a legitimate `Chunk` object (never larger than that payload) is
/// small enough to take the buffered path in the common case, while the streaming path still
/// enforces the same per-chunk ceiling on anything that reaches it.
pub const STREAM_STORE_THRESHOLD_BYTES: usize = chunk_utils::MAX_CHUNK_BYTES;

// The ceiling must exceed every object a healthy store authors below it — a blob (< threshold), a
// chunk (<= max chunk), and the chunk threshold itself — so the ordering is a compile-time freeze.
const _: () = assert!(MAX_OBJECT_BYTES > chunk_utils::CHUNK_THRESHOLD_BYTES);
const _: () = assert!(MAX_OBJECT_BYTES > chunk_utils::MAX_CHUNK_BYTES);

/// The largest window, as a power of two, that a zstd decoder of untrusted bytes accepts: 8 MiB.
///
/// A zstd frame names its own window, and the decoder allocates and fills a buffer that size
/// before it produces a byte past it, so a frame can make its decoder hold up to 128 MiB (the
/// library's default ceiling) while every output-length bound downstream still looks satisfied.
/// Every frame this build writes, at the compression levels it uses, declares a window of at most
/// 2 MiB, so 8 MiB refuses nothing a forklift writer produced and bounds what a hostile one can.
pub(crate) const MAX_DECODE_WINDOW_LOG: u32 = 23;

/// A zstd stream decoder over untrusted bytes, refusing any frame whose window is larger than
/// [`MAX_DECODE_WINDOW_LOG`] allows. The only way production code opens a zstd decoder:
/// `clippy.toml` disallows the library's own constructors.
///
/// # Arguments
/// * `reader` - The compressed bytes.
///
/// # Returns
/// * `Ok(Decoder)`       - The window-bounded decoder.
/// * `Err(io::Error)`    - The decoder could not be created.
#[allow(clippy::disallowed_methods)] // the bounded constructor every other decoder goes through
pub(crate) fn bounded_zstd_decoder<'a, R: std::io::BufRead>(
    reader: R,
) -> std::io::Result<zstd::stream::read::Decoder<'a, R>> {
    let mut decoder = zstd::stream::read::Decoder::with_buffer(reader)?;
    decoder.window_log_max(MAX_DECODE_WINDOW_LOG)?;
    Ok(decoder)
}

/// [`bounded_zstd_decoder`] for a frame compressed against a raw-content dictionary (a delta
/// against its base).
///
/// # Arguments
/// * `payload`    - The compressed frame.
/// * `dictionary` - The content the frame was compressed against.
///
/// # Returns
/// * `Ok(Decoder)`       - The window-bounded decoder.
/// * `Err(io::Error)`    - The decoder could not be created.
#[allow(clippy::disallowed_methods)] // the bounded constructor every other decoder goes through
pub(crate) fn bounded_zstd_dictionary_decoder<'a>(
    payload: &'a [u8],
    dictionary: &[u8],
) -> std::io::Result<zstd::stream::read::Decoder<'static, &'a [u8]>> {
    let mut decoder = zstd::stream::read::Decoder::with_dictionary(payload, dictionary)?;
    decoder.window_log_max(MAX_DECODE_WINDOW_LOG)?;
    Ok(decoder)
}

/// Whether `bytes` are exactly one zstd data frame, ending where `bytes` end. A zstd decoder reads
/// on past the end of a frame, decoding a second frame and skipping skippable ones, so without
/// this check a record could spell its object across several frames, or carry bytes after it
/// that nothing reads.
pub(crate) fn is_one_zstd_frame(bytes: &[u8]) -> bool {
    const ZSTD_FRAME_MAGIC: [u8; 4] = 0xFD2F_B528u32.to_le_bytes();
    bytes.starts_with(&ZSTD_FRAME_MAGIC)
        && zstd::zstd_safe::find_frame_compressed_size(bytes) == Ok(bytes.len())
}

/// Why a bounded zstd decode of untrusted bytes failed.
#[derive(Debug)]
pub(crate) enum BoundedDecodeError {
    /// Not a decodable zstd stream (corrupt, truncated, or not zstd).
    Malformed(String),
    /// Decoding produced a byte past `MAX_OBJECT_BYTES` — a bomb, or a grandfathered
    /// over-ceiling object; indistinguishable without finishing the decode, which is
    /// exactly what this refusal exists to avoid.
    OverCeiling,
}

/// Decode a whole zstd frame from untrusted bytes, refusing to *produce* more than
/// `MAX_OBJECT_BYTES` bytes. Store-wide policy for the sites that decode bytes the code has no
/// reason to trust yet (unlike a loose file's own decode, which is safe-as-written because it
/// only ever reads back what this store itself wrote).
///
/// Takes `impl Read` rather than `&[u8]`: a slice still implements `Read` at no cost to callers,
/// and it is what makes the streaming property testable — a throttled, counting `Read` wrapper
/// can prove the decoder stopped pulling input before the frame ended, instead of decoding it
/// whole and checking the output length after the fact.
///
/// Read one byte past the declared ceiling: producing it is what proves the frame is over. A
/// bare `take(MAX_OBJECT_BYTES)` cannot tell "decoded to exactly the ceiling" (legal) apart from
/// "silently truncated at the ceiling" (an over-ceiling frame returned as plausible bytes).
pub(crate) fn decode_object_bounded(compressed: impl Read) -> Result<Vec<u8>, BoundedDecodeError> {
    let buffered = std::io::BufReader::with_capacity(zstd::zstd_safe::DCtx::in_size(), compressed);
    let mut decoder =
        bounded_zstd_decoder(buffered).map_err(|e| BoundedDecodeError::Malformed(e.to_string()))?;
    let mut bytes = Vec::new();
    decoder
        .by_ref()
        .take(MAX_OBJECT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| BoundedDecodeError::Malformed(e.to_string()))?;

    if bytes.len() > MAX_OBJECT_BYTES {
        return Err(BoundedDecodeError::OverCeiling);
    }

    Ok(bytes)
}

/// Push a new line character to the content.
///
/// # Arguments
/// * `content` - The content to push the new line character to.
pub fn push_new_line(content: &mut Vec<u8>) {
    content.push(globals::BYTE_NEW_LINE);
}

/// Push an end of text byte to the content.
///
/// # Arguments
/// * `content` - The content to push the end of text byte to.
pub fn push_end_of_text(content: &mut Vec<u8>) {
    content.push(globals::BYTE_END_OF_TEXT);
}

/// Push a space character to the content.
///
/// # Arguments
/// * `content` - The content to push the space character to.
pub fn push_space(content: &mut Vec<u8>) {
    content.push(globals::BYTE_SPACE);
}

/// Push a null (zero) byte to the content.
///
/// # Arguments
/// * `content` - The content to push the null byte to.
pub fn push_null(content: &mut Vec<u8>) {
    content.push(globals::BYTE_NULL);
}

thread_local! {
    /// A short-lived, thread-local cache of decoded parcel *bytes*, active only while a
    /// [`ParcelReadMemo`] guard is held on this thread. See that type for the why.
    static PARCEL_BYTES_MEMO: std::cell::RefCell<Option<std::collections::HashMap<String, std::rc::Rc<Vec<u8>>>>> =
        const { std::cell::RefCell::new(None) };
}

/// An RAII guard that memoizes parcel **decodes** on the current thread for its lifetime.
///
/// Parcels deliberately bypass the shared read cache (`retrieve_object_by_hash_uncached`),
/// because a whole-history walk reads each parcel about once, so caching them is pure churn.
/// `compact --all`'s reachability phase is the one exception: it reads the *same* parcel set
/// several times over — the live-set walk (`gc_utils::collect_live_set` →
/// `collect_reachable_for_sweep`, then again per parcel for its `tree_hash`) and, when new deltas
/// must be built, the path-base walk (`compute_path_bases` → `collect_reachable`,
/// `topo_order_oldest_first`, then again per parcel for its `tree_hash`). Measured on a
/// 401-parcel synthetic warehouse: 2005 logical parcel reads when both walks run (garbage or
/// loose objects present) — exactly 5.0 per parcel, matching the roadmap's "~5" estimate — and
/// 802 (2.0 per parcel) in the steady-state case where only the live-set walk runs. Each read is
/// a pack lookup + zstd decode + Blake3 verify. This guard scopes a decode cache to exactly that
/// phase: a parcel is decoded once and every later read in the phase is an `Rc`-shared clone —
/// collapsing both cases to exactly 1 decode per parcel.
///
/// It stores the decoded *bytes* (not the parsed [`Parcel`]) so it needs no `Clone` on the model
/// and stays cheap on memory; the parse is the small residual. It is thread-local and single-
/// scoped (`compact` runs its reachability serially under the store lock), and is dropped before
/// the parallel pack-write batch, so a worker thread never sees or shares it.
pub struct ParcelReadMemo(());

impl ParcelReadMemo {
    /// Begin memoizing parcel decodes on this thread until the returned guard drops.
    pub fn activate() -> ParcelReadMemo {
        PARCEL_BYTES_MEMO.with(|memo| *memo.borrow_mut() = Some(std::collections::HashMap::new()));
        ParcelReadMemo(())
    }
}

impl Drop for ParcelReadMemo {
    fn drop(&mut self) {
        PARCEL_BYTES_MEMO.with(|memo| *memo.borrow_mut() = None);
    }
}

/// A parcel read's decoded bytes: either a plain owned `Vec` (the common, non-memo path) or an
/// `Rc`-shared clone served from an active [`ParcelReadMemo`]. Both variants deref to `[u8]`, so
/// callers that only need to borrow the bytes (the parse) don't care which one they got.
enum ParcelBytes {
    Owned(Vec<u8>),
    Shared(std::rc::Rc<Vec<u8>>),
}

impl std::ops::Deref for ParcelBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            ParcelBytes::Owned(bytes) => bytes,
            ParcelBytes::Shared(bytes) => bytes,
        }
    }
}

/// Read a parcel's decoded bytes, serving and populating the [`ParcelReadMemo`] cache when one is
/// active on this thread. When no guard is held (the common case — audit, history, any whole-walk
/// caller), this takes a plain direct read with no `Rc` allocation at all: zero-cost outside
/// `compact`'s reachability phase, not just zero *reuse*.
fn read_parcel_bytes(hash: &str) -> Result<ParcelBytes, String> {
    read_parcel_bytes_faulted(hash).map_err(|(error, _)| error)
}

/// [`read_parcel_bytes`], whose error also says what the store's answer tells of the parcel.
fn read_parcel_bytes_faulted(hash: &str) -> Result<ParcelBytes, (String, file_utils::ReadFault)> {
    let faulted = |(error, cause)| (error, file_utils::ReadFault::of(cause));
    let memo_active = PARCEL_BYTES_MEMO.with(|memo| memo.borrow().is_some());

    if !memo_active {
        return Ok(ParcelBytes::Owned(
            file_utils::retrieve_object_by_hash_uncached_classified(hash).map_err(faulted)?,
        ));
    }

    if let Some(hit) =
        PARCEL_BYTES_MEMO.with(|memo| memo.borrow().as_ref().and_then(|c| c.get(hash).cloned()))
    {
        return Ok(ParcelBytes::Shared(hit));
    }

    let bytes = std::rc::Rc::new(
        file_utils::retrieve_object_by_hash_uncached_classified(hash).map_err(faulted)?,
    );

    PARCEL_BYTES_MEMO.with(|memo| {
        if let Some(cache) = memo.borrow_mut().as_mut() {
            cache.insert(hash.to_string(), std::rc::Rc::clone(&bytes));
        }
    });

    Ok(ParcelBytes::Shared(bytes))
}

/// Load and parse the parcel object with the given hash from the object store.
///
/// # Arguments
/// * `hash` - The hash of the parcel object.
///
/// # Returns
/// * `Ok(Parcel)`  - The parsed parcel.
/// * `Err(String)` - If the object does not exist, could not be parsed, or is not a parcel.
pub fn load_parcel(hash: &str) -> Result<Parcel, String> {
    // Parcels are stored full (never delta'd) and a walk reads each one about once, so the read
    // cache only taxes them (a per-read key allocation and churn) without ever paying off — read
    // them straight, and leave the cache to the trees and blobs that actually reuse it. The one
    // exception is `compact --all`, which re-reads the same parcel set several times; a
    // `ParcelReadMemo` guard (held only for that phase) collapses those re-reads to one decode.
    let bytes = read_parcel_bytes(hash)?;

    decode_parcel(hash, &bytes)
}

/// [`load_parcel`], telling a store that cannot give the parcel's bytes (the outer error, with
/// what the store's answer says of the parcel) from bytes that are not a parcel (the inner one).
pub(crate) fn load_parcel_judged(
    hash: &str,
) -> Result<Result<Parcel, NotAParcel>, (String, file_utils::ReadFault)> {
    let bytes = read_parcel_bytes_faulted(hash)?;

    Ok(decode_parcel_judged(hash, &bytes))
}

/// [`load_parcel`], whose error says what it tells of the parcel: a whole object of another kind
/// is a verdict, [`file_utils::Decided::OtherKind`], and bytes this build cannot parse are
/// [`file_utils::ReadFault::Newer`].
pub(crate) fn load_parcel_faulted(hash: &str) -> Result<Parcel, (String, file_utils::ReadFault)> {
    load_parcel_judged(hash)?.map_err(|error| match error {
        NotAParcel::Other(message) => other_kind(message),
        NotAParcel::Newer(message) => (message, file_utils::ReadFault::Newer),
    })
}

/// Parse object bytes the store gave, which it verified against their address: bytes this build
/// cannot parse are no damage, so their refusal is [`file_utils::ReadFault::Newer`], never a
/// verdict.
fn parse_verified(bytes: &[u8]) -> Result<ParsedObject, (String, file_utils::ReadFault)> {
    parser::object::loose_object_parser::parse(bytes)
        .map_err(|error| (error, file_utils::ReadFault::Newer))
}

/// The refusal of a whole object of a kind this build knows that is not the kind asked for: the
/// one verdict a parse of verified bytes gives.
fn other_kind(message: String) -> (String, file_utils::ReadFault) {
    (message, file_utils::ReadFault::Decided(file_utils::Decided::OtherKind))
}

/// Why object bytes that read whole are not a parcel ([`decode_parcel_judged`]): told from the
/// one parse of those bytes, so a caller never reads the object again to learn which.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NotAParcel {
    /// They are another kind of object, whole: the message names its type.
    Other(String),

    /// They match their address, so they are no damage, but this build cannot parse them: a
    /// newer Forklift may have written them. No verdict on the object.
    Newer(String),
}

impl From<NotAParcel> for String {
    fn from(refusal: NotAParcel) -> String {
        match refusal {
            NotAParcel::Other(message) | NotAParcel::Newer(message) => message,
        }
    }
}

/// Decode a parcel's object bytes. A refusal names the parcel it came from, so a walk that meets a
/// malformed one says which.
pub(crate) fn decode_parcel(hash: &str, bytes: &[u8]) -> Result<Parcel, String> {
    decode_parcel_judged(hash, bytes).map_err(String::from)
}

/// [`decode_parcel`], telling bytes that are another kind of object from bytes that are none.
pub(crate) fn decode_parcel_judged(hash: &str, bytes: &[u8]) -> Result<Parcel, NotAParcel> {
    match parser::object::loose_object_parser::parse(bytes).map_err(|e| {
        NotAParcel::Newer(format!("Parcel {} could not be read by this Forklift: {}", hash, e))
    })? {
        ParsedObject::Parcel(parcel) => Ok(parcel),
        other => Err(NotAParcel::Other(format!(
            "Object {} is a {}, not a parcel.",
            hash,
            other.get_type()
        ))),
    }
}

/// A bounded content-addressed cache of *parsed* trees, one layer above `file_utils`'s raw-bytes
/// read cache. A tree's hash is its content and `parser::object::loose_object_parser::parse` is a
/// pure function of the bytes (no environment, no randomness), so a hash-keyed parse is valid
/// forever — the only question is how much of it to keep around, not when to invalidate it.
///
/// Without this, a reconstruction-heavy walk that revisits the same tree from many descents
/// (`resolve_tree_file` walking root→leaf once per changed file, each time re-entering the same
/// shared ancestors) re-parses that tree's bytes — reallocating every entry's name and hash
/// `String` — on every visit, even though the byte cache below already served the decompressed
/// bytes for free. Caching the *parse* turns every visit after the first into a pointer clone.
///
/// Mirrors `file_utils`'s read cache exactly — both share [`super::two_gen_cache::TwoGenCache`]'s
/// eviction/bounding shape, so they can't silently drift apart. Same warehouse-qualified key
/// (`read_cache_key`, so a server hosting several warehouses never serves one's parsed tree for
/// another's request). It is weighted by each tree's raw object size (the number already in hand
/// from the byte-cache read that always precedes a parse here) as an inexpensive proxy for the
/// parsed form's live memory — budgeted well below the byte cache's own 128 MiB, since a parsed
/// tree's `String`s cost more live memory per input byte than the bytes they were parsed from,
/// and this cache is additive on top of (not a replacement for) the byte cache it sits above.
const TREE_PARSE_CACHE_BUDGET: usize = 32 * 1024 * 1024;

/// Trees whose raw bytes exceed this are not cached (one huge tree must not evict the whole
/// working set of small trees a walk actually revisits) — the same one-eighth-of-budget ratio
/// `file_utils::READ_CACHE_MAX_ENTRY` uses.
const TREE_PARSE_CACHE_MAX_ENTRY: usize = TREE_PARSE_CACHE_BUDGET / 8;

fn tree_parse_cache() -> &'static crate::util::two_gen_cache::TwoGenCache<TreeItem> {
    static CACHE: std::sync::OnceLock<crate::util::two_gen_cache::TwoGenCache<TreeItem>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        crate::util::two_gen_cache::TwoGenCache::new(
            TREE_PARSE_CACHE_BUDGET,
            TREE_PARSE_CACHE_MAX_ENTRY,
        )
    })
}

fn tree_parse_cache_get(hash: &str) -> Option<std::sync::Arc<TreeItem>> {
    tree_parse_cache().get(&file_utils::read_cache_key(hash))
}

/// Drop the current warehouse's entries from the parsed-tree cache (see
/// `pack_utils::forget_warehouse`).
pub(crate) fn forget_cached_trees() {
    forget_trees_prefixed(&file_utils::read_cache_prefix());
}

/// Drop the parsed trees whose key starts with `prefix`.
pub(crate) fn forget_trees_prefixed(prefix: &str) {
    tree_parse_cache().remove_prefixed(prefix);
}

fn tree_parse_cache_put(hash: &str, tree: std::sync::Arc<TreeItem>, weight: usize) {
    tree_parse_cache().put(&file_utils::read_cache_key(hash), tree, weight);
}

/// Read and parse a tree object's bytes straight from the byte cache, touching the parsed-tree
/// cache neither for a hit nor a put. The shared core of both `load_tree`'s and
/// [`load_tree_shared`]'s miss path — the parse itself, and the byte length [`load_tree_shared`]
/// needs to weigh the cache entry it inserts.
///
/// # Returns
/// * `Ok((TreeItem, usize))` - The parsed tree and its raw (pre-parse) object byte length.
/// * `Err(String)`           - If the object does not exist, could not be parsed, or is not a tree.
fn parse_tree_uncached(hash: &str) -> Result<(TreeItem, usize), String> {
    parse_tree_uncached_faulted(hash).map_err(|(error, _)| error)
}

/// [`parse_tree_uncached`], whose error says what it tells of the tree: a whole object of another
/// kind is [`file_utils::Decided::OtherKind`], and bytes this build cannot parse
/// [`file_utils::ReadFault::Newer`] ([`parse_verified`]).
fn parse_tree_uncached_faulted(
    hash: &str,
) -> Result<(TreeItem, usize), (String, file_utils::ReadFault)> {
    // Only the parse borrows the bytes, so take the shared `Arc` — a byte-cache hit is a pointer
    // clone under its lock, not a copy of the whole tree object.
    let bytes = file_utils::retrieve_object_by_hash_shared_classified(hash)
        .map_err(|(error, cause)| (error, file_utils::ReadFault::of(cause)))?;
    let tree = match parse_verified(&bytes)? {
        ParsedObject::Tree(tree) => tree,
        other => {
            return Err(other_kind(format!(
                "Object {} is a {}, not a tree.",
                hash,
                other.get_type()
            )));
        }
    };

    Ok((tree, bytes.len()))
}

/// Load and parse the tree object with the given hash from the object store, sharing the parsed
/// result through the process-wide parsed-tree cache (see the module-level
/// [`super::two_gen_cache::TwoGenCache`] this is built on). Note that only one level is loaded: the
/// returned tree's subtree children carry their hashes, but their own children must be loaded
/// separately.
///
/// Callers that only need to borrow the tree (walk its entries, look one up by name) should
/// prefer this over [`load_tree`]: a cache hit is a pointer clone, not a copy of the tree's
/// entries. Prefer it specifically for a tree a caller expects to *revisit* — a resolve or walk
/// that re-enters the same shared ancestors from many descents. A one-shot caller that reads each
/// tree at most once (a full-history walk, an export) should still use [`load_tree`]: caching a
/// tree it will never revisit only pays a cache-maintenance tax and evicts trees other callers
/// (in the same process) would have reused.
///
/// # Arguments
/// * `hash` - The hash of the tree object.
///
/// # Returns
/// * `Ok(Arc<TreeItem>)` - The parsed tree, shared with the cache.
/// * `Err(String)`       - If the object does not exist, could not be parsed, or is not a tree.
pub fn load_tree_shared(hash: &str) -> Result<std::sync::Arc<TreeItem>, String> {
    if let Some(tree) = tree_parse_cache_get(hash) {
        return Ok(tree);
    }

    let (tree, weight) = parse_tree_uncached(hash)?;

    let tree = std::sync::Arc::new(tree);
    tree_parse_cache_put(hash, std::sync::Arc::clone(&tree), weight);
    Ok(tree)
}

/// Load and parse the tree object with the given hash from the object store.
/// Note that only one level is loaded: the returned tree's subtree children carry their
/// hashes, but their own children must be loaded separately.
///
/// This owns-the-tree form is for callers that keep or mutate the result. Callers that only
/// *borrow* the tree (a walk that just reads entries) should use [`load_tree_shared`], which hands
/// back the cached `Arc` so a hit is a pointer clone rather than a clone of every entry.
///
/// A cache hit is served the same way `load_tree_shared` serves one (a pointer clone, then one
/// `TreeItem` clone off the lock — cheap, since only one tree level is ever loaded, see the
/// type's doc comment). A cache *miss*, though, is parsed and returned directly without ever
/// entering the parsed-tree cache: this owned form is also the one every one-shot walk uses (gc
/// reachability, `git export`, `merge`, `audit`), and those never revisit a tree they load, so
/// caching it here would only evict the shared-ancestor working set `load_tree_shared`'s
/// revisit-heavy callers actually rely on, for a cache entry that would never be hit again.
///
/// # Arguments
/// * `hash` - The hash of the tree object.
///
/// # Returns
/// * `Ok(TreeItem)` - The parsed tree.
/// * `Err(String)`  - If the object does not exist, could not be parsed, or is not a tree.
pub fn load_tree(hash: &str) -> Result<TreeItem, String> {
    load_tree_faulted(hash).map_err(|(error, _)| error)
}

/// [`load_tree`], whose error says what it tells of the tree, as [`parse_tree_uncached_faulted`]'s.
pub(crate) fn load_tree_faulted(hash: &str) -> Result<TreeItem, (String, file_utils::ReadFault)> {
    if let Some(tree) = tree_parse_cache_get(hash) {
        // The single clone an owned caller needs happens here, *outside* the cache lock.
        return Ok((*tree).clone());
    }

    Ok(parse_tree_uncached_faulted(hash)?.0)
}

/// Load and parse the blob object with the given hash from the object store.
///
/// # Arguments
/// * `hash` - The hash of the blob object.
///
/// # Returns
/// * `Ok(Blob)`    - The parsed blob.
/// * `Err(String)` - If the object does not exist, could not be parsed, or is not a blob.
pub fn load_blob(hash: &str) -> Result<Blob, String> {
    load_blob_faulted(hash).map_err(|(error, _)| error)
}

/// [`load_blob`], whose error says what it tells of the blob, as [`parse_tree_uncached_faulted`]'s.
pub(crate) fn load_blob_faulted(hash: &str) -> Result<Blob, (String, file_utils::ReadFault)> {
    // Borrow-only (the parse), so share the cached `Arc` — the win the read cache exists for on a
    // reconstruction-heavy walk (`blame`/`diff`/`export`) that reloads the same blobs and bases.
    let bytes = file_utils::retrieve_object_by_hash_shared_classified(hash)
        .map_err(|(error, cause)| (error, file_utils::ReadFault::of(cause)))?;
    match parse_verified(&bytes)? {
        ParsedObject::Blob(blob) => Ok(blob),
        other => Err(other_kind(format!("Object {} is a {}, not a blob.", hash, other.get_type()))),
    }
}

/// Parse an already-in-hand tree object's bytes read from *this warehouse's own local store*,
/// without any store read of its own — the bytes-in-hand sibling of [`load_tree`], for a caller
/// that already holds a classified read's verified bytes
/// ([`file_utils::read_object_classified`]) and would otherwise have to trigger a second,
/// independent read of the same hash just to get from "bytes" to "parsed tree"
/// (`office_utils::load_object_classified`, FORK-81 PR #120 round 3, F1).
///
/// **Not [`parse_tree_bytes`]** — deliberately no [`enforce_object_ceiling`] call, matching
/// [`load_tree`]'s own read path (`retrieve_object_by_hash_shared` → … →
/// [`file_utils::read_object_classified`], the very core this function's bytes came from), which
/// never enforces the ceiling either (see [`MAX_OBJECT_BYTES`]'s own "gates the way in only" doc
/// comment: a pre-existing over-ceiling object authored before that policy existed must stay fully
/// readable). [`parse_tree_bytes`] enforces it because *its* bytes arrive from an external,
/// not-yet-store-validated source (a bundle import, a remote fetch); this function's bytes are
/// already-accepted local content, exactly as trusted as any other local read.
///
/// # Returns
/// * `Ok(TreeItem)` - The parsed tree.
/// * `Err(String)`  - If `bytes` could not be parsed, or is not a tree.
pub(crate) fn parse_local_tree_bytes(hash: &str, bytes: &[u8]) -> Result<TreeItem, String> {
    match parser::object::loose_object_parser::parse(bytes)? {
        ParsedObject::Tree(tree) => Ok(tree),
        other => Err(format!("Object {} is a {}, not a tree.", hash, other.get_type())),
    }
}

/// [`parse_local_tree_bytes`]'s parcel sibling — see that function's own doc comment for why this
/// is not the ceiling-enforcing form (parcels are stored full and read via the same
/// never-enforces-on-read core [`load_parcel`] uses).
///
/// # Returns
/// * `Ok(Parcel)`  - The parsed parcel.
/// * `Err(String)` - If `bytes` could not be parsed, or is not a parcel.
pub(crate) fn parse_local_parcel_bytes(hash: &str, bytes: &[u8]) -> Result<Parcel, String> {
    match parser::object::loose_object_parser::parse(bytes)? {
        ParsedObject::Parcel(parcel) => Ok(parcel),
        other => Err(format!("Object {} is a {}, not a parcel.", hash, other.get_type())),
    }
}

/// [`parse_local_tree_bytes`]'s blob sibling — see that function's own doc comment for why this is
/// not the ceiling-enforcing form (matches [`load_blob`]'s own never-enforces-on-read core).
///
/// # Returns
/// * `Ok(Blob)`    - The parsed blob.
/// * `Err(String)` - If `bytes` could not be parsed, or is not a blob.
pub(crate) fn parse_local_blob_bytes(hash: &str, bytes: &[u8]) -> Result<Blob, String> {
    match parser::object::loose_object_parser::parse(bytes)? {
        ParsedObject::Blob(blob) => Ok(blob),
        other => Err(format!("Object {} is a {}, not a blob.", hash, other.get_type())),
    }
}

/// Load and parse the recipe object with the given hash from the object store. The recipe's
/// structural invariants are enforced by the parser at this point (`sum(chunk_sizes)` equals
/// the declared total, every chunk hash is lowercase hex, no chunk exceeds the per-chunk
/// ceiling) — a lying `content_hash` is *not* caught here (only a real assembly re-derives it).
///
/// # Arguments
/// * `hash` - The hash of the recipe object.
///
/// # Returns
/// * `Ok(Recipe)` - The parsed, structurally valid recipe.
/// * `Err(String)` - If the object does not exist, is not a recipe, or is structurally invalid.
pub fn load_recipe(hash: &str) -> Result<Recipe, String> {
    load_recipe_faulted(hash).map_err(|(error, _)| error)
}

/// [`load_recipe`], whose error says what it tells of the recipe, as
/// [`parse_tree_uncached_faulted`]'s.
fn load_recipe_faulted(hash: &str) -> Result<Recipe, (String, file_utils::ReadFault)> {
    // Borrow-only (the parse), so share the cached `Arc` — a recipe is re-read on every
    // materialization, diff, and gc/audit descent of the same chunked file.
    let bytes = file_utils::retrieve_object_by_hash_shared_classified(hash)
        .map_err(|(error, cause)| (error, file_utils::ReadFault::of(cause)))?;

    parse_recipe_verified(hash, &bytes)
}

/// Parse a recipe from the verified bytes of object `hash`.
fn parse_recipe_verified(
    hash: &str,
    bytes: &[u8],
) -> Result<Recipe, (String, file_utils::ReadFault)> {
    match parse_verified(bytes)? {
        ParsedObject::Recipe(recipe) => Ok(recipe),
        other => {
            Err(other_kind(format!("Object {} is a {}, not a recipe.", hash, other.get_type())))
        }
    }
}

/// The ordered chunk hashes of a recipe named by `hash`, loaded from the local object store.
/// The convenience the closure-audit and download descents both want: they never need the sizes
/// or the content hash, only which chunk objects a recipe references.
///
/// # Arguments
/// * `hash` - The hash of the recipe object (a chunked file's tree-entry hash).
///
/// # Returns
/// * `Ok(Vec<String>)` - The recipe's chunk hashes, in order.
/// * `Err(String)`     - If the recipe is absent, not a recipe, or structurally invalid.
pub fn recipe_chunk_hashes(hash: &str) -> Result<Vec<String>, String> {
    recipe_chunk_hashes_faulted(hash).map_err(|(error, _)| error)
}

/// [`recipe_chunk_hashes`], whose error says what it tells of the recipe.
pub fn recipe_chunk_hashes_faulted(
    hash: &str,
) -> Result<Vec<String>, (String, file_utils::ReadFault)> {
    Ok(load_recipe_faulted(hash)?.chunks.into_iter().map(|chunk| chunk.hash).collect())
}

/// Parse a recipe from raw object bytes the caller already holds (rather than reading it from the
/// local object store), enforcing the whole-object ceiling first. This is the store-backed
/// recipe-load path the AWS head needs for the commit-gate chunk descent (§9.4b W4): a working
/// pallet's recipe is a file-entry object, so it is *not* mirrored into the audit scratch — the
/// head fetches its bytes from object storage and parses them here, without ever persisting a
/// (potentially large) recipe in the scratch. The ceiling check bounds a hand-crafted over-size
/// recipe the same way [`store_object_bytes`] would on any other import path.
///
/// # Arguments
/// * `hash`  - The hash the bytes are addressed by (for the error message; not re-verified here —
///   the caller reads it from a content-addressed store that already verified it).
/// * `bytes` - The full (uncompressed) recipe object bytes.
///
/// # Returns
/// * `Ok(Recipe)`  - The parsed, structurally valid recipe.
/// * `Err(String)` - If the bytes exceed the ceiling, are not a recipe, or are structurally invalid.
pub fn parse_recipe_bytes(hash: &str, bytes: &[u8]) -> Result<Recipe, String> {
    parse_recipe_bytes_faulted(hash, bytes).map_err(|(error, _)| error)
}

/// [`parse_recipe_bytes`], whose error says what it tells of the recipe. Bytes that do not parse are
/// told as whole ones this build cannot read, those over the ceiling too, so the caller must have
/// checked them against `hash`.
pub fn parse_recipe_bytes_faulted(
    hash: &str,
    bytes: &[u8],
) -> Result<Recipe, (String, file_utils::ReadFault)> {
    enforce_object_ceiling(bytes).map_err(|error| (error, file_utils::ReadFault::Newer))?;

    parse_recipe_verified(hash, bytes)
}

/// Parse a tree from raw object bytes the caller already holds (rather than reading it from the
/// local object store), enforcing the whole-object ceiling first. The store-backed tree-load path
/// the AWS head needs for the commit-gate closure prune (§9.4b W1): pruning a new parcel's tree
/// against the prior head's (already-complete) tree requires reading the prior head's subtrees,
/// which are *not* mirrored into the audit scratch (they are already-audited history) — so the head
/// fetches their bytes from object storage and parses them here. The ceiling check bounds a
/// hand-crafted over-size tree the same way [`store_object_bytes`] would on any other import path.
///
/// # Arguments
/// * `hash`  - The hash the bytes are addressed by (for the error message; not re-verified here —
///   the caller reads it from a content-addressed store that already verified it).
/// * `bytes` - The full (uncompressed) tree object bytes.
///
/// # Returns
/// * `Ok(TreeItem)` - The parsed tree.
/// * `Err(String)`  - If the bytes exceed the ceiling, or are not a tree.
pub fn parse_tree_bytes(hash: &str, bytes: &[u8]) -> Result<TreeItem, String> {
    enforce_object_ceiling(bytes)?;

    match parser::object::loose_object_parser::parse(bytes)? {
        ParsedObject::Tree(tree) => Ok(tree),
        other => Err(format!("Object {} is a {}, not a tree.", hash, other.get_type())),
    }
}

/// Parse a parcel from raw object bytes the caller already holds, enforcing the whole-object
/// ceiling first: [`parse_tree_bytes`]'s counterpart, for a head that walks parcel history
/// straight from object storage.
///
/// # Arguments
/// * `hash`  - The hash the bytes are addressed by (for the error message; not re-verified here).
/// * `bytes` - The full (uncompressed) parcel object bytes.
///
/// # Returns
/// * `Ok(Parcel)`  - The parsed parcel.
/// * `Err(String)` - If the bytes exceed the ceiling, or are not a parcel.
pub fn parse_parcel_bytes(hash: &str, bytes: &[u8]) -> Result<Parcel, String> {
    enforce_object_ceiling(bytes)?;

    decode_parcel(hash, bytes)
}

/// Load and parse the chunk object with the given hash from the object store. The per-chunk
/// ceiling is enforced on read by the parser.
///
/// # Arguments
/// * `hash` - The hash of the chunk object.
///
/// # Returns
/// * `Ok(Chunk)`   - The parsed chunk.
/// * `Err(String)` - If the object does not exist, is not a chunk, or exceeds the chunk ceiling.
pub fn load_chunk(hash: &str) -> Result<Chunk, String> {
    let bytes = file_utils::retrieve_object_by_hash_shared(hash)?;

    match parser::object::loose_object_parser::parse(&bytes)? {
        ParsedObject::Chunk(chunk) => Ok(chunk),
        other => Err(format!("Object {} is a {}, not a chunk.", hash, other.get_type())),
    }
}

/// [`resolve_tree_entry`], for a file only: `None` where the path is a folder.
pub fn resolve_tree_file(
    root_tree_hash: &str,
    path: &str,
) -> Result<Option<(String, DirEntryType)>, String> {
    let entry = resolve_tree_entry(root_tree_hash, path)?;

    Ok(entry.filter(|(_, item_type)| *item_type != DirEntryType::Tree))
}

/// Resolve a file or folder inside a tree by its warehouse path, loading subtree objects along the
/// way.
///
/// # Arguments
/// * `root_tree_hash` - The hash of the root tree.
/// * `path`           - The warehouse path, not the root.
///
/// # Returns
/// * `Ok(Some((String, DirEntryType)))` - The entry's hash and type ([`DirEntryType::Tree`] for a
///   folder).
/// * `Ok(None)`                         - If the path does not exist.
/// * `Err(String)`                      - If a tree object could not be loaded.
pub fn resolve_tree_entry(
    root_tree_hash: &str,
    path: &str,
) -> Result<Option<(String, DirEntryType)>, String> {
    // Every ancestor along the walk is only ever borrowed (name/hash lookups), so the shared
    // form pays off here in particular: a caller resolving many paths under the same root (a
    // `diff --staged` render loop, one call per changed file) re-enters the same shared ancestor
    // trees over and over, and each re-entry after the first is a pointer clone out of the cache
    // instead of a re-parse.
    let mut current = load_tree_shared(root_tree_hash)?;
    let components: Vec<&str> = path.split('/').collect();

    for (index, component) in components.iter().enumerate() {
        let is_last = index == components.len() - 1;

        if is_last {
            let file = current
                .get_files()
                .find(|(name, _)| name == component)
                .map(|(_, item)| (item.hash.clone(), item.item_type));

            return Ok(file.or_else(|| {
                current
                    .get_subtrees()
                    .find(|(name, _)| name == component)
                    .map(|(_, item)| (item.hash.clone(), DirEntryType::Tree))
            }));
        }

        let subtree = current
            .get_subtrees()
            .find(|(name, _)| name == component)
            .map(|(_, item)| item.hash.clone());

        match subtree {
            Some(subtree_hash) => current = load_tree_shared(&subtree_hash)?,
            None => return Ok(None),
        }
    }

    Ok(None)
}

/// The hash of an empty (root) tree: the canonical base for comparing or merging against
/// "nothing" — a root parcel with no parent (cherry-pick), or the reserved empty-tree diff
/// token (`diff :empty <revision>`, the head's CLI surface). Building and storing it is cheap
/// and content-addressed (identical every time), so every caller gets the same hash back and
/// the object always exists once any caller has run.
///
/// # Returns
/// * `Ok(String)`  - The hash of the (now-stored) empty tree.
/// * `Err(String)` - If the object could not be stored.
pub fn empty_tree_hash() -> Result<String, String> {
    let empty = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
    let mut object = LooseObjectBuilder::build_tree(&empty);
    object.store()?;

    Ok(object.hash)
}

/// Create a blob for a file. To store this in the object store, use the `LooseObjectBuilder`.
///
/// # Arguments
/// * `file_name`  - The name of the file.
/// * `entry_path` - The path to the file.
/// * `item_type`  - The type of the directory entry.
///
/// # Returns
/// * `Ok(Blob)`    - The blob for the file.
/// * `Err(String)` - The error message if the blob could not be created.
pub fn get_blob_for_file(
    file_name: &str,
    entry_path: &Path,
    item_type: &DirEntryType,
) -> Result<Blob, String> {
    let file_content = if *item_type == DirEntryType::SymbolicLink {
        let target = std::fs::read_link(entry_path).map_err(|e| {
            format!("Failed to read the target of symlink \"{}\": {}", file_name, e)
        })?;

        target
            .to_str()
            .ok_or("Error while parsing the name of a symlink as UTF-8.".to_string())
            .map(|s| s.as_bytes().to_vec())
    } else {
        std::fs::read(entry_path)
            .map_err(|e| format!("Error while reading file \"{}\": {}", file_name, e))
    }?;

    Ok(Blob { content: file_content })
}

/// The loose bytes of a blob holding `content`: an object the store accepts, for a test that needs
/// stored bytes and not merely hashed ones.
pub fn blob_bytes(content: &[u8]) -> Vec<u8> {
    LooseObjectBuilder::build_blob(&Blob { content: content.to_vec() }).content
}

/// The Blake3 hex hash of raw (uncompressed) object bytes — the object's identity.
///
/// # Arguments
/// * `bytes` - The full object bytes.
///
/// # Returns
/// * `String` - The hash (lowercase hex).
pub fn hash_object_bytes(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// [`hash_object_bytes`] of everything `reader` yields, streamed, so an object is never held
/// whole to be hashed.
///
/// # Returns
/// * `Ok(String)`         - The hash (lowercase hex).
/// * `Err(std::io::Error)` - `reader` failed.
pub fn hash_object_reader(mut reader: impl std::io::Read) -> std::io::Result<String> {
    let mut hasher = blake3::Hasher::new();
    std::io::copy(&mut reader, &mut hasher)?;
    Ok(hasher.finalize().to_hex().to_string())
}

/// The content-addressing check on an object's computed hash `actual`: what
/// [`verify_object_bytes`] decides, for a caller that hashed the bytes as a stream.
///
/// # Returns
/// * `Ok(())`      - `actual` is `hash`.
/// * `Err(String)` - It is not (the object store is corrupt); the message names both.
pub fn verify_object_hash(hash: &str, actual: &str) -> Result<(), String> {
    if actual != hash {
        return Err(format!(
            "Object {} is corrupt: its stored bytes hash to {} instead (content-addressing violated).",
            hash, actual
        ));
    }

    Ok(())
}

/// Whether `text` is an object hash in its one canonical spelling: 64 lowercase hex characters,
/// as every hash in the store is written. Anything else — uppercase included, which would pass as
/// "a hash" and then miss every byte-for-byte comparison and path lookup — is not.
pub fn is_object_hash(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Verify that raw `bytes` are the object addressed by `hash` — the content-addressing invariant,
/// enforced on the way *out* of the store as [`store_object_bytes`] enforces it on the way in.
///
/// An object's hash *is* the Blake3 of its raw bytes, so any read — a loose file, a full pack
/// record, or a delta reconstructed against its base — must reproduce that hash. A mismatch means
/// the stored bytes are corrupt (a damaged pack or loose file, or a delta rebuilt against the
/// wrong base): the read fails loudly instead of silently returning wrong bytes under a store
/// whose whole pitch is tamper-evident history. Blake3 is fast (and parallel) enough that this
/// costs a small fraction of the surrounding decompression.
///
/// # Arguments
/// * `hash`  - The hex hash the bytes are addressed by.
/// * `bytes` - The raw (uncompressed) object bytes read back from the store.
///
/// # Returns
/// * `Ok(())`      - If the bytes hash to `hash`.
/// * `Err(String)` - If they do not (the object store is corrupt).
pub fn verify_object_bytes(hash: &str, bytes: &[u8]) -> Result<(), String> {
    #[cfg(test)]
    VERIFY_CALLS.with(|calls| calls.set(calls.get() + 1));

    verify_object_hash(hash, &hash_object_bytes(bytes))
}

/// Store a copy of stored object `hash` whose loose object version byte is `version`, its hash
/// right for those bytes, as a newer Forklift would write one; return its hash. Writes past the
/// store's version gate, which only a newer build's own writes do.
#[cfg(test)]
pub(crate) fn store_copy_in_version(hash: &str, version: u8) -> String {
    let mut bytes = file_utils::retrieve_object_by_hash_uncached(hash).unwrap();
    assert!(version < 0x80 && bytes[0] == 1, "a single-byte version over the current one");
    bytes[0] = version;
    let newer = hash_object_bytes(&bytes);
    file_utils::write_object_to_file(
        &DurablePath::loose_object(&newer).unwrap(),
        zstd::encode_all(&bytes[..], 0).unwrap(),
    )
    .unwrap();
    newer
}

#[cfg(test)]
thread_local! {
    /// How many times [`verify_object_bytes`] ran on this thread — for tests that pin how many
    /// hash passes a read costs.
    pub(crate) static VERIFY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Validate an object's content address and every import-side size policy without storing it.
/// Native transport packs use this after reconstructing a quarantined record: publication must
/// enforce the same boundary as [`store_object_bytes`], even though the object's final home is an
/// aggregate pack rather than a loose file.
pub fn validate_imported_object(claimed_hash: &str, bytes: &[u8]) -> Result<(), String> {
    verify_object_bytes(claimed_hash, bytes)?;
    check_object_form(claimed_hash, bytes)
}

/// Check a whole object's form the way every store takes one in from elsewhere: the whole-object
/// ceiling, then [`enforce_header_policy`] (a version this build reads, a header and a blob version
/// in their one spelling, a chunk under its ceiling, a tree, parcel or recipe that parses to its
/// canonical bytes). The hash is the caller's to check first, so damaged bytes are reported as
/// damage rather than as a malformed object. [`ObjectFormCheck`] is the same check over bytes still
/// arriving.
///
/// # Arguments
/// * `claimed_hash` - The object's hash (for the messages).
/// * `bytes`        - The full (uncompressed) object bytes.
///
/// # Returns
/// * `Ok(())`      - If a store may take the object in.
/// * `Err(String)` - The refusal, naming the object and why.
pub fn check_object_form(claimed_hash: &str, bytes: &[u8]) -> Result<(), String> {
    enforce_object_ceiling(bytes)?;
    enforce_header_policy(claimed_hash, bytes)
}

/// Store raw object bytes received from elsewhere (a remote or a bundle). The claimed
/// hash is verified against the bytes first — nothing unverified may enter the object
/// store — and the object is compressed at rest like locally built ones.
///
/// # Arguments
/// * `claimed_hash` - The hash the bytes are supposed to have.
/// * `bytes`        - The raw (uncompressed) object bytes.
///
/// # Returns
/// * `Ok(true)`    - If the object was stored.
/// * `Ok(false)`   - If the store already holds it intact ([`whole_objects::is_held_intact`]), so
///   nothing was written. A damaged copy is replaced.
/// * `Err(String)` - If the hash does not match the bytes, or the write failed.
pub fn store_object_bytes(claimed_hash: &str, bytes: &[u8]) -> Result<bool, String> {
    store_object_bytes_impl(claimed_hash, bytes, true)
}

/// The gate-free sibling of [`store_object_bytes`]: identical hash verification, ceilings,
/// compression and atomic write, but never consults [`whole_objects::is_held_intact`] first — so
/// it overwrites whatever bytes are already at the object's path rather than skipping the write.
/// A sibling entry point, not a flag on [`store_object_bytes`] itself: every existing caller of
/// that function still skips an object the store holds intact.
///
/// This exists for two callers. The D4 corrupt-candidate refetch (DESIGN.html §3.1.1,
/// [`remote_utils::fetch_corrupt_replacements`](crate::util::remote_utils::fetch_corrupt_replacements)),
/// and a full repack's salvage of a damaged pack (FORK-194), which writes a recovered object over
/// an unreadable copy. That check judges large file content by its header, so it can count such a
/// copy as held.
/// A corrupt loose dentry is never deleted before its replacement is fetched — deleting it would
/// create a window with no copy at all if the fetch then failed. Instead, once a verified good
/// copy is in hand, this function's call into [`file_utils::write_object_to_file`] (→
/// `write_file_atomically`) supersedes the corrupt bytes with one atomic rename: at every instant
/// the path holds either the old (corrupt) bytes or the new (verified) ones, never neither.
///
/// # Returns
/// * `Ok(())`      - The object was verified and stored, replacing whatever was there before.
/// * `Err(String)` - If the hash does not match the bytes, an object/chunk ceiling was exceeded,
///   or the write failed.
pub(crate) fn force_store_object_bytes(claimed_hash: &str, bytes: &[u8]) -> Result<(), String> {
    store_object_bytes_impl(claimed_hash, bytes, false).map(|_| ())
}

/// Shared body for [`store_object_bytes`] and [`force_store_object_bytes`]: the only difference
/// between the two is whether `whole_objects::is_held_intact` is consulted
/// before writing — everything else (hash check, ceilings, compression, the write itself) is one
/// code path so the two can never silently drift apart.
fn store_object_bytes_impl(
    claimed_hash: &str,
    bytes: &[u8],
    check_presence: bool,
) -> Result<bool, String> {
    let actual = hash_object_bytes(bytes);

    if actual != claimed_hash {
        return Err(format!(
            "Object content does not match its claimed hash {} (actual: {}); refusing to store it.",
            claimed_hash, actual
        ));
    }

    // The whole-object ceiling and the object's form (import and local write share this policy).
    // Reads never reach here, so a grandfathered giant stays readable; only new authorship or a
    // fresh import is gated. The chunk ceiling it includes keeps a malicious recipe from naming an
    // over-size chunk and loosening the streaming-assembly memory bound.
    check_object_form(claimed_hash, bytes)?;

    if check_presence && whole_objects::is_held_intact(claimed_hash)? {
        return Ok(false);
    }

    let compressed = zstd::encode_all(bytes, 0)
        .map_err(|e| format!("Error while compressing object {}: {}", claimed_hash, e))?;

    file_utils::write_object_to_file(&DurablePath::loose_object(claimed_hash)?, compressed)?;

    Ok(true)
}

/// Refuse a parsed object body that is not the bytes its own format version's builder writes for
/// the value it parsed to. An object is named by the hash of its bytes, so a second spelling of
/// one value (entries out of order, trailing bytes, a missing terminator) would give it a second
/// name, and a redaction or a signature naming the first would not reach the second.
///
/// The builder is the one of the version the body *declares*, never the latest: an object written
/// in an older version stays readable. So the builders of every version this build reads are a
/// frozen part of the format; changing what one writes would make every object it wrote
/// unreadable.
///
/// # Arguments
/// * `kind`    - The object kind, for the message.
/// * `rebuilt` - The body the parsed version's builder writes for the parsed value.
/// * `body`    - The body as stored, from its version through the end of the object.
///
/// # Returns
/// * `Ok(())`      - If they are the same bytes.
/// * `Err(String)` - If they are not.
pub fn check_canonical(kind: &str, rebuilt: &[u8], body: &[u8]) -> Result<(), String> {
    canonical_or_refused(kind, rebuilt == body)
}

/// [`check_canonical`]'s verdict and refusal, for a parser that compares as it reads instead of
/// rebuilding the whole body.
///
/// # Arguments
/// * `kind`      - The object kind, for the message.
/// * `canonical` - Whether the bytes the format writes are the stored ones.
///
/// # Returns
/// * `Ok(())`      - If they are.
/// * `Err(String)` - If they are not.
pub fn canonical_or_refused(kind: &str, canonical: bool) -> Result<(), String> {
    if !canonical {
        return Err(format!(
            "The {} is not in its canonical form: the bytes its format writes for it differ from the \
             stored ones.",
            kind
        ));
    }

    Ok(())
}

/// Why [`peek_object_header`] read no header.
#[derive(Debug, PartialEq, Eq)]
pub enum PeekError {
    /// The header begins with a loose object version this build does not read. Since an object's
    /// name is the hash of its bytes, such an object can never be rewritten into a version this
    /// build reads: it was written by a newer Forklift, or the bytes are not an object at all.
    /// Callers that otherwise let an unreadable header pass refuse on this one.
    UnknownVersion(u64),

    /// The bytes are not a header, or not yet a whole one (a streamed prefix may still be short).
    Malformed(String),
}

impl std::fmt::Display for PeekError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeekError::UnknownVersion(version) => write!(
                formatter,
                "The object has loose object version {}, which this build does not read. A newer \
                 Forklift wrote it, or it is not a Forklift object; update the binary.",
                version
            ),
            PeekError::Malformed(reason) => formatter.write_str(reason),
        }
    }
}

impl From<PeekError> for String {
    fn from(error: PeekError) -> String {
        error.to_string()
    }
}

/// The refusal for an object arriving from elsewhere whose version this build does not read: an
/// object that cannot be read must not be stored as though it could.
fn unknown_version_error(claimed_hash: &str, version: u64) -> String {
    format!(
        "Object {} has loose object version {}, which this build does not read; refusing to store \
         it. A newer Forklift wrote it, or it is not a Forklift object; update the binary.",
        claimed_hash, version
    )
}

/// Peek a whole loose object's header without a full parse: its type and the length of the header
/// (version VLQ, type VLQ, content-length VLQ, then the null right after it). The payload is
/// everything after the header, so `bytes.len() - header_len` is the true payload length.
///
/// The header is held to the rule the object parser holds it to (`parser/object/version/
/// v2024_09_04.rs`, `read_header`): the null comes right after the content length, and the content
/// length is exactly the number of bytes after the null. A peek that disagreed with the parser
/// would call an object well-formed that the parser refuses, or misplace its payload.
///
/// # Arguments
/// * `bytes` - The full (uncompressed) object bytes.
///
/// # Returns
/// * `Ok((ObjectType, usize))`         - The object type and the header length in bytes.
/// * `Err(PeekError::UnknownVersion)`  - If the version is one this build does not read.
/// * `Err(PeekError::Malformed)`       - If the header is malformed, cut short, or declares a
///   content length other than the bytes that follow it.
pub fn peek_object_header(bytes: &[u8]) -> Result<(ObjectType, usize), PeekError> {
    let peeked = peek_object_header_prefix(bytes)?;

    let header_len = peeked.header_len.ok_or_else(|| {
        PeekError::Malformed(
            "The object header does not end in a null byte right after its content length."
                .to_string(),
        )
    })?;
    check_declared_length(peeked.content_length, (bytes.len() - header_len) as u64)?;

    Ok((peeked.object_type, header_len))
}

/// What [`peek_object_header_prefix`] read of a header.
#[derive(Debug, PartialEq)]
struct PeekedHeader {
    object_type: ObjectType,
    /// The header's length, its null included; `None` while the null is still to arrive.
    header_len: Option<usize>,
    /// The content length the header declares. Only a whole object can be held to it.
    content_length: u64,
}

/// Refuse a header whose declared content length is not the number of bytes that follow it.
fn check_declared_length(declared: u64, actual: u64) -> Result<(), PeekError> {
    if declared != actual {
        return Err(PeekError::Malformed(format!(
            "The object header declares {} bytes of content, but {} follow it.",
            declared, actual
        )));
    }

    Ok(())
}

/// [`peek_object_header`] over the first bytes of an object still arriving. The header ends with
/// the byte right after its content length, which must be a null; until that byte has arrived the
/// header's length is unknown. The declared content length is returned for the caller to check
/// once the whole object has arrived.
///
/// # Returns
/// * `Ok(PeekedHeader)`                - The type, the declared content length, and the header
///   length (`None` when the prefix ends right after the
///   content length).
/// * `Err(PeekError::UnknownVersion)` - As soon as the version is whole, however short the prefix.
/// * `Err(PeekError::Malformed)`      - If the version, type or length is malformed or cut short,
///   or the byte after the length is not a null.
fn peek_object_header_prefix(bytes: &[u8]) -> Result<PeekedHeader, PeekError> {
    let (version, version_len) = byte_utils::number_from_vlq_bytes(0, bytes)
        .map_err(|e| PeekError::Malformed(format!("Failed to peek object version: {}", e)))?;

    LooseObjectVersion::from_code(version).map_err(|_| PeekError::UnknownVersion(version))?;

    let (type_code, type_len) = byte_utils::number_from_vlq_bytes(version_len, bytes)
        .map_err(|e| PeekError::Malformed(format!("Failed to peek object type: {}", e)))?;
    let after_type = version_len + type_len;

    let object_type = ObjectType::from_code(type_code).map_err(PeekError::Malformed)?;

    let (content_length, length_len) = byte_utils::number_from_vlq_bytes(after_type, bytes)
        .map_err(|e| {
            PeekError::Malformed(format!("Failed to peek object content length: {}", e))
        })?;
    let after_length = after_type + length_len;

    let header_len = match bytes.get(after_length) {
        None => None,
        Some(&globals::BYTE_NULL) => Some(after_length + 1),
        Some(_) => {
            return Err(PeekError::Malformed(
                "The object header does not end in a null byte right after its content length."
                    .to_string(),
            ));
        }
    };

    Ok(PeekedHeader { object_type, header_len, content_length })
}

/// The longest header [`peek_object_header_prefix`] can read: three VLQs of at most ten bytes each,
/// and the null. A prefix this long that still does not peek is malformed, not short.
pub(crate) const MAX_HEADER_BYTES: usize = 31;

/// The type an object's header names, read from the object's first bytes alone: at most
/// [`MAX_HEADER_BYTES`] of them, or the whole object when it is shorter. Nothing past the header is
/// read, so the content is neither hashed nor checked against the declared length.
///
/// # Returns
/// * `Ok(ObjectType)` - The type the header names.
/// * `Err(String)`    - The prefix is not the start of an object header this build reads.
pub fn peek_object_type(prefix: &[u8]) -> Result<ObjectType, String> {
    match peek_object_header_prefix(prefix) {
        Ok(peeked) => Ok(peeked.object_type),
        Err(PeekError::UnknownVersion(version)) => Err(format!(
            "The object header names version {}, which this build does not read.",
            version
        )),
        Err(PeekError::Malformed(reason)) => Err(reason),
    }
}

/// The type and content length the header at the start of `prefix` declares, or `None` where it is
/// not one this build reads. Neither is checked against the content.
pub(crate) fn peek_type_and_length(prefix: &[u8]) -> Option<(ObjectType, u64)> {
    let peeked = peek_object_header_prefix(prefix).ok()?;
    Some((peeked.object_type, peeked.content_length))
}

/// Enforce an object's form on the way *into* the store. An object whose version this build does
/// not read is refused: it could never be read back. So is one whose header is malformed, and a
/// tree, parcel or recipe whose body does not parse, since the parser refuses any spelling but the
/// one its builder writes: an object is named by the hash of its bytes, so a second spelling of one
/// object would be a second name for it, and a redaction or a signature naming the first would not
/// reach the second. A blob or chunk body is raw bytes and has one spelling once its header does. A
/// `Chunk`-typed object whose payload exceeds `chunk_utils::MAX_CHUNK_BYTES` is refused; the check
/// is on the true payload length, which a well-formed header declares exactly.
///
/// # Arguments
/// * `claimed_hash` - The object's hash (for the error message).
/// * `bytes`        - The full (uncompressed) object bytes.
///
/// # Returns
/// * `Ok(())`      - If the object is well-formed, of a version this build reads, and not an
///   over-size chunk.
/// * `Err(String)` - Otherwise.
fn enforce_header_policy(claimed_hash: &str, bytes: &[u8]) -> Result<(), String> {
    let (object_type, header_len) = match peek_object_header(bytes) {
        Ok(header) => header,
        Err(PeekError::UnknownVersion(version)) => {
            return Err(unknown_version_error(claimed_hash, version));
        }
        Err(PeekError::Malformed(reason)) => {
            return Err(malformed_object_error(claimed_hash, &reason));
        }
    };

    match object_type {
        ObjectType::Chunk => {
            let payload_len = bytes.len() - header_len;
            if payload_len > chunk_utils::MAX_CHUNK_BYTES {
                return Err(format!(
                    "Chunk object {} has a {}-byte payload, above the {}-byte chunk ceiling; refusing to store it.",
                    claimed_hash,
                    payload_len,
                    chunk_utils::MAX_CHUNK_BYTES
                ));
            }
        }
        ObjectType::Tree | ObjectType::Parcel | ObjectType::Recipe => {
            enforce_structured_body(claimed_hash, bytes)?;
        }
        ObjectType::Blob => {
            check_blob_version(&bytes[header_len..])
                .map_err(|reason| malformed_object_error(claimed_hash, &reason))?;
        }
    }

    Ok(())
}

/// The most bytes a VLQ of a `u64` takes.
const MAX_VLQ_BYTES: usize = 10;

/// Check that a blob body begins with a blob format version this build reads, in its shortest
/// spelling: the rest of a blob is raw content with one spelling, so this is all a blob's form
/// adds to its header's. It reads at most [`MAX_VLQ_BYTES`] of the body, so the streaming store
/// can check it without holding the blob.
///
/// # Returns
/// * `Ok(())`      - If the body starts with a known blob version.
/// * `Err(String)` - If it does not, why.
fn check_blob_version(body: &[u8]) -> Result<(), String> {
    let (code, _) = byte_utils::number_from_vlq_bytes(0, body)
        .map_err(|e| format!("Failed to parse blob version: {}", e))?;
    crate::enums::object::blob_version::BlobVersion::from_code(code).map(|_| ())
}

/// Refuse a tree, parcel or recipe whose bytes the object parser does not read, its canonical-form
/// check included. A tree is checked without being built (`loose_object_parser::check`): it can hold
/// hundreds of thousands of entries, and nothing here needs them.
fn enforce_structured_body(claimed_hash: &str, bytes: &[u8]) -> Result<(), String> {
    crate::parser::object::loose_object_parser::check(bytes)
        .map_err(|reason| malformed_object_error(claimed_hash, &reason))
}

/// The refusal for an object arriving from elsewhere that is not well-formed.
fn malformed_object_error(claimed_hash: &str, reason: &str) -> String {
    format!(
        "Object {} is not a well-formed object ({}); refusing to store it.",
        claimed_hash, reason
    )
}

/// The honest refusal for an object that exceeds the whole-object ceiling: it names the limit and,
/// for the one object kind that can legitimately approach it, the practical bound the ceiling
/// implies (a very large single directory, or an un-representably large chunked file) — so a
/// maintainer who hits it learns *why*, not just *that*, they hit it.
fn object_ceiling_error(object_type: Option<&ObjectType>, len: usize) -> String {
    let implication = match object_type {
        // ~88 bytes/entry ⇒ ~762,000 entries in one directory at the ceiling.
        Some(ObjectType::Tree) => {
            ": a single directory of roughly 762,000 entries. Split it \
            across subdirectories"
        }
        // ~68 bytes/entry ⇒ ~987,000 chunks ⇒ ~964 GiB at the average chunk size.
        Some(ObjectType::Recipe) => {
            ": a chunked file of roughly 964 GiB at the average chunk \
            size. A single file beyond that is not representable by one recipe"
        }
        _ => "",
    };

    format!(
        "Object is {} bytes, above the {}-byte whole-object ceiling{}; refusing to store it.",
        len, MAX_OBJECT_BYTES, implication
    )
}

/// Refuse an object whose byte length exceeds the whole-object ceiling — the write-side check, for
/// a locally authored object whose type is already known (a tree or recipe `stack` is about to
/// author). The import-side counterpart is the peek-and-check inside [`store_object_bytes`].
///
/// # Arguments
/// * `object_type` - The object's type (only tailors the message).
/// * `len`         - The object's full (uncompressed) byte length.
///
/// # Returns
/// * `Ok(())`      - If the object is within the ceiling.
/// * `Err(String)` - If it exceeds `MAX_OBJECT_BYTES`.
pub fn check_object_ceiling(object_type: &ObjectType, len: usize) -> Result<(), String> {
    if len <= MAX_OBJECT_BYTES {
        return Ok(());
    }

    Err(object_ceiling_error(Some(object_type), len))
}

/// Enforce the whole-object ceiling on the way *into* the store from an untrusted source (a bundle
/// or a remote). The check is on the true byte length, so a lying header cannot slip an over-ceiling
/// object through; the peeked type only tailors the message (and a header that cannot be peeked
/// still fails on length alone).
fn enforce_object_ceiling(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() <= MAX_OBJECT_BYTES {
        return Ok(());
    }

    let object_type = peek_object_header(bytes).ok().map(|(object_type, _)| object_type);
    Err(object_ceiling_error(object_type.as_ref(), bytes.len()))
}

/// What a streamed store attempt observed about the bytes it consumed.
struct StreamOutcome {
    /// The total raw bytes actually read (for the exact-length/truncation check).
    read_total: u64,

    /// The Blake3 hex hash of those bytes (to verify against the claimed hash).
    hash: String,

    /// The object's form as it arrived, judged only once the hash verifies, as the buffered path
    /// judges it, so damaged bytes are reported as damage.
    form: ObjectFormCheck,
}

/// Why a streamed object's form is refused.
enum StreamRefusal {
    UnknownVersion(u64),
    Malformed(String),
    /// A tree, parcel or recipe longer than the whole-object ceiling, which is never buffered.
    OverCeiling(ObjectType, u64),
}

/// How far an [`ObjectFormCheck`] has read the object's header.
enum StreamHeader {
    /// Not yet whole: the bytes so far are kept to peek again.
    Pending(Vec<u8>),
    /// Read: the type, the header's length and the content length it declares.
    Read { object_type: ObjectType, header_len: usize, content_length: u64 },
    /// Refused; the stream is still read through so its hash can be judged first.
    Refused(StreamRefusal),
}

/// [`check_object_form`] over an object whose bytes are still arriving, for a store that never
/// holds a blob or a chunk whole. Feed it every byte of the object in order with
/// [`update`](Self::update), check the hash, then [`finish`](Self::finish) it.
///
/// It holds the header, the start of a blob's body, and the whole of a tree, parcel or recipe up to
/// the whole-object ceiling, since those are checked whole. A blob or chunk is never held, and a blob is
/// not held to the whole-object ceiling (the streaming store's callers bound a blob's length
/// themselves). A tree, parcel or recipe longer than the ceiling is refused, and one whose header
/// declares it so is never held at all.
pub struct ObjectFormCheck {
    claimed_hash: String,
    read_total: u64,
    header: StreamHeader,
    /// The object so far, while it is a tree, parcel or recipe whose header declares it under the
    /// whole-object ceiling and no more has arrived than it declares.
    structured: Option<Vec<u8>>,
    /// The start of a blob's body, up to the most bytes its version can take.
    blob_head: Option<Vec<u8>>,
    /// Whether the object is a tree, parcel or recipe whose header declares it past the
    /// whole-object ceiling. One that only grows past its declared length is refused on that.
    over_ceiling: bool,
}

impl ObjectFormCheck {
    /// A check of the object named `claimed_hash` (the name is for the messages).
    pub fn new(claimed_hash: &str) -> ObjectFormCheck {
        ObjectFormCheck {
            claimed_hash: claimed_hash.to_string(),
            read_total: 0,
            header: StreamHeader::Pending(Vec::new()),
            structured: None,
            blob_head: None,
            over_ceiling: false,
        }
    }

    /// Take the object's next bytes.
    ///
    /// # Returns
    /// * `Ok(())`      - Nothing is refused yet.
    /// * `Err(String)` - The object is a chunk past the chunk ceiling: refused at once, so the rest
    ///   need not be read.
    pub fn update(&mut self, data: &[u8]) -> Result<(), String> {
        self.read_total += data.len() as u64;

        if let Some(bytes) = self.structured.as_mut() {
            bytes.extend_from_slice(data);
        }
        if let Some(head) = self.blob_head.as_mut() {
            let wanted = MAX_VLQ_BYTES.saturating_sub(head.len()).min(data.len());
            head.extend_from_slice(&data[..wanted]);
        }

        // Peek the header until it is whole. It is at most `MAX_HEADER_BYTES` long, so a prefix
        // that long which still does not peek is malformed; a shorter one may only be short.
        if let StreamHeader::Pending(prefix) = &mut self.header {
            prefix.extend_from_slice(data);
            match peek_object_header_prefix(prefix) {
                Ok(PeekedHeader { object_type, header_len: Some(header_len), content_length }) => {
                    if matches!(
                        object_type,
                        ObjectType::Tree | ObjectType::Parcel | ObjectType::Recipe
                    ) {
                        // One that declares itself past the ceiling is refused without ever being
                        // held; one that only grows past it is let go of below.
                        if (header_len as u64).saturating_add(content_length)
                            > MAX_OBJECT_BYTES as u64
                        {
                            self.over_ceiling = true;
                        } else {
                            self.structured = Some(std::mem::take(prefix));
                        }
                    } else if object_type == ObjectType::Blob {
                        let body = &prefix[header_len..];
                        self.blob_head = Some(body[..body.len().min(MAX_VLQ_BYTES)].to_vec());
                    }
                    self.header = StreamHeader::Read { object_type, header_len, content_length };
                }
                Ok(PeekedHeader { header_len: None, .. }) => {}
                // A whole version is judged at once, however short the prefix.
                Err(PeekError::UnknownVersion(version)) => {
                    self.header = StreamHeader::Refused(StreamRefusal::UnknownVersion(version))
                }
                Err(PeekError::Malformed(reason)) if prefix.len() >= MAX_HEADER_BYTES => {
                    self.header = StreamHeader::Refused(StreamRefusal::Malformed(reason))
                }
                Err(PeekError::Malformed(_)) => {}
            }
        }

        // A tree, parcel or recipe longer than its header declares is no longer held: its declared
        // length is already wrong, and `finish` refuses it on that. Its declared length is under
        // the ceiling, so it is never held past the ceiling either.
        if let StreamHeader::Read { header_len, content_length, .. } = self.header {
            if self.structured.is_some()
                && self.read_total.saturating_sub(header_len as u64) > content_length
            {
                self.structured = None;
            }
        }

        // A `Chunk`-typed object whose payload exceeds the per-chunk ceiling is refused mid-stream,
        // before the whole (bounded) payload is even read.
        if let StreamHeader::Read { object_type: ObjectType::Chunk, header_len, .. } = self.header {
            if self.read_total.saturating_sub(header_len as u64)
                > chunk_utils::MAX_CHUNK_BYTES as u64
            {
                return Err(format!(
                    "Chunk object {} exceeds the {}-byte chunk ceiling; refusing to store it.",
                    self.claimed_hash,
                    chunk_utils::MAX_CHUNK_BYTES
                ));
            }
        }

        Ok(())
    }

    /// The object's type, once its header has been read.
    pub fn object_type(&self) -> Option<&ObjectType> {
        match &self.header {
            StreamHeader::Read { object_type, .. } => Some(object_type),
            StreamHeader::Pending(_) | StreamHeader::Refused(_) => None,
        }
    }

    /// Judge the whole object, once every byte has been fed and its hash has verified.
    ///
    /// # Returns
    /// * `Ok(())`      - If a store may take the object in.
    /// * `Err(String)` - The refusal: an unknown version, a header or blob version that is not in
    ///   its one spelling, a declared length other than the bytes that followed, a
    ///   tree, parcel or recipe that does not parse to its canonical bytes or is
    ///   above the whole-object ceiling.
    pub fn finish(self) -> Result<(), String> {
        let claimed_hash = self.claimed_hash.as_str();

        // The stream is over, so the object is whole: a header still pending is judged as a whole
        // object's, and a read one is held to the content length it declares.
        let refusal = match self.header {
            StreamHeader::Pending(prefix) => match peek_object_header(&prefix) {
                Ok(_) => None,
                Err(PeekError::UnknownVersion(version)) => {
                    Some(StreamRefusal::UnknownVersion(version))
                }
                Err(PeekError::Malformed(reason)) => Some(StreamRefusal::Malformed(reason)),
            },
            // The declared length is judged first, as the buffered check judges it: a header that
            // declares more than followed is malformed, not over the ceiling.
            StreamHeader::Read { object_type, header_len, content_length } => {
                match check_declared_length(content_length, self.read_total - header_len as u64) {
                    Err(error) => Some(StreamRefusal::Malformed(error.to_string())),
                    Ok(()) if self.over_ceiling => {
                        Some(StreamRefusal::OverCeiling(object_type, self.read_total))
                    }
                    Ok(()) => self
                        .blob_head
                        .as_deref()
                        .map_or(Ok(()), check_blob_version)
                        .err()
                        .map(StreamRefusal::Malformed),
                }
            }
            StreamHeader::Refused(refusal) => Some(refusal),
        };

        match refusal {
            Some(StreamRefusal::UnknownVersion(version)) => {
                Err(unknown_version_error(claimed_hash, version))
            }
            Some(StreamRefusal::Malformed(reason)) => {
                Err(malformed_object_error(claimed_hash, &reason))
            }
            Some(StreamRefusal::OverCeiling(object_type, length)) => {
                Err(object_ceiling_error(Some(&object_type), length as usize))
            }
            None => self
                .structured
                .map_or(Ok(()), |bytes| enforce_structured_body(claimed_hash, &bytes)),
        }
    }
}

/// Store an object streamed from `reader`, bounding memory to a small constant for a blob or a
/// chunk whatever its size or declared length, for a tree, which is held whole and checked where it
/// lies, to a buffer of its bytes, which doubles as it grows, and one of its longest entry's, and for
/// a parcel or recipe, which is parsed whole, to a multiple of its bytes (its bytes, the parsed
/// value and the rebuilt bytes it is compared against; about four for a recipe) — the
/// unconditional defense behind the bundle-import
/// bomb ceiling (DESIGN.html §9.4b, §5.0 row D item 7). Exactly `expected_len` bytes are read (a
/// shorter stream is reported as truncation), hashed through an incremental Blake3, and
/// zstd-encoded incrementally to a temp file in the object's own shard folder; the temp file is
/// promoted with an atomic rename **only** if the finished hash matches `claimed_hash`. A mismatch
/// (a bomb, a corrupt or a truncated record) discards the temp file — so nothing unverified ever
/// lands and a failed import cleans up after itself.
///
/// The whole-object ceiling (`MAX_OBJECT_BYTES`) is not enforced on a blob: the bundle importer,
/// its only production caller, refuses a record whose declared length is above it before
/// streaming a byte, and the bundle tests store their pre-ceiling giant blob through this path
/// because it skips the check. The per-type chunk ceiling *is* enforced — a `Chunk`-typed object
/// whose payload exceeds `MAX_CHUNK_BYTES` is refused mid-stream, exactly as
/// [`store_object_bytes`] refuses it whole. So is the object's form, as [`enforce_header_policy`]
/// holds it: a malformed header or blob version is refused, and a tree, parcel or recipe is held
/// in memory and checked before it is promoted, or refused when it is above the whole-object
/// ceiling. Every refusal of form but the chunk ceiling's is made only once the hash verifies, so
/// damaged bytes are reported as damage; a chunk past its ceiling is refused mid-stream, before
/// its hash is known, since no hash would make it storable.
///
/// # Arguments
/// * `claimed_hash` - The hash the streamed bytes must have.
/// * `reader`       - The source of the raw (uncompressed) object bytes.
/// * `expected_len` - The exact number of bytes the record declares (for the truncation check).
///
/// # Returns
/// * `Ok(true)`    - The object was verified, stored, and — once
///   [`taint_utils::activate`](crate::util::taint_utils::activate) has been
///   called in this process — no durability taint was found standing for this
///   root on the re-check that runs right before this returns (see
///   [`file_utils::sync_dir_or_taint`]). An unactivated process skips that
///   re-check entirely.
/// * `Ok(false)`   - The object was already held whole (temp discarded, nothing written).
/// * `Err(String)` - On a short/truncated stream, a hash mismatch, an over-ceiling chunk, an
///   object that is not well formed (an unknown version, a header or blob version
///   in a second spelling, a tree, parcel or recipe that does not parse or is not
///   canonical), a tree, parcel or recipe above the whole-object ceiling, or I/O.
///   A directory-sync failure specifically leaves the object visible at
///   `final_path` with its directory entry not proven durable — once activated,
///   that is recorded as a taint over exactly that path (see
///   [`file_utils::sync_dir_or_taint`]). A later
///   `heal_utils::heal_if_tainted` call restages exactly that path and clears the
///   taint once it is durable again.
pub fn store_object_stream(
    claimed_hash: &str,
    reader: &mut impl Read,
    expected_len: u64,
) -> Result<bool, String> {
    // One path for the temp, the rename and the directory sync, so all three name one directory.
    let final_path = DurablePath::loose_object(claimed_hash)?;
    let (Some(folder_path), Some(file_name)) =
        (final_path.as_path().parent(), final_path.as_path().file_name())
    else {
        return Err(format!("The object path for {} has no fan-out folder.", claimed_hash));
    };
    let file_name = file_name.to_string_lossy();
    file_utils::create_folder_if_not_exists(folder_path)?;

    // A temp file in the object's own shard folder, unique per write. `write_file_atomically`
    // (`file_utils.rs`) names its own temp files unique-per-write the same way (a process-wide
    // atomic counter plus the pid), off `TEMP_COUNTER`, which this path does not draw from — two
    // independent counters can coincidentally reach the same numeric value, so if this path used
    // the identical `"{name}.tmp~{pid}-{id}"` infix, a write here and a concurrent
    // `write_file_atomically` write for the *same* hash (e.g. one thread streaming a large
    // duplicate-hash bundle record while another fetches the same hash loose) could collide on
    // one temp path — precisely the hazard `write_file_atomically`'s own per-write-uniqueness
    // comment exists to prevent. A distinct infix (`.stream.tmp` here, `.tmp~` there) rules the
    // collision out structurally: the two paths can never match regardless of either counter's
    // value, which is stronger than relying on the counters staying apart.
    static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let write_id = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Every return before the rename hands the temp off removes it, so a failed import leaves no
    // partial file behind.
    let temp = file_utils::UnpublishedTemp::new(folder_path.join(format!(
        "{}.stream.tmp{}-{}",
        file_name,
        std::process::id(),
        write_id
    )));

    // Stream to the temp file, hashing and (chunk-)ceiling-checking as we go.
    let outcome = stream_to_temp(claimed_hash, reader, expected_len, temp.path())?;

    // Exactly `expected_len`, not fewer: a short stream is a truncated record, reported the same
    // way the buffered import path reports it.
    if outcome.read_total != expected_len {
        return Err(format!(
            "The bundle is truncated: a record declared {} bytes but only {} remained.",
            expected_len, outcome.read_total
        ));
    }

    // Content-addressing: nothing unverified may land.
    if outcome.hash != claimed_hash {
        return Err(format!(
            "Object content does not match its claimed hash {} (actual: {}); refusing to store it.",
            claimed_hash, outcome.hash
        ));
    }

    outcome.form.finish()?;

    // Already present (an idempotent re-import): drop the temp and report the skip.
    if whole_objects::is_held_intact(claimed_hash)? {
        return Ok(false);
    }

    // Promote atomically. The temp file's bytes were already fsynced in `stream_to_temp`, so the
    // rename can never publish a name whose contents never reached disk; fsync the directory so the
    // rename itself survives power loss (mirrors `file_utils::write_file_atomically`). A sync
    // failure taints `final_path` (the same fire-site class `write_file_atomically`'s own
    // immediate branch belongs to — this path exists only because it cannot reuse that function's
    // temp-naming scheme, not because its durability contract differs); a sync success is
    // re-checked against any taint already standing for this root before this function may report
    // `Ok(true)` — see `file_utils::sync_dir_or_taint`. A taint already standing refuses the
    // promotion before the rename, and the temp goes.
    file_utils::refuse_if_taint_standing(&[&final_path])?;
    file_utils::rename(temp.path(), final_path.as_path())
        .map_err(|e| format!("Error while moving a streamed object into place: {}", e))?;
    temp.hand_off();
    file_utils::sync_dir_or_taint(folder_path, &[&final_path])?;

    Ok(true)
}

/// The streaming core of [`store_object_stream`]: read exactly up to `expected_len` bytes from
/// `reader`, hash them, zstd-encode them to `temp_path`, and enforce the per-chunk ceiling on a
/// `Chunk`-typed object mid-stream. Returns what it observed; the caller verifies length + hash and
/// form, then promotes or discards the temp file. Peak memory is one read block plus zstd's own
/// window, and for a tree, parcel or recipe the object itself, under the whole-object ceiling.
fn stream_to_temp(
    claimed_hash: &str,
    reader: &mut impl Read,
    expected_len: u64,
    temp_path: &Path,
) -> Result<StreamOutcome, String> {
    let temp_file = std::fs::File::create(temp_path)
        .map_err(|e| format!("Error while creating a streamed object temp file: {}", e))?;
    let mut encoder = zstd::stream::Encoder::new(std::io::BufWriter::new(temp_file), 0)
        .map_err(|e| format!("Error while starting a streamed object: {}", e))?;

    let mut hasher = blake3::Hasher::new();
    let mut read_total: u64 = 0;
    let mut form = ObjectFormCheck::new(claimed_hash);
    let mut block = vec![0u8; 64 * 1024];

    let mut bounded = reader.take(expected_len);

    loop {
        let read = bounded
            .read(&mut block)
            .map_err(|e| format!("Error while reading a streamed object: {}", e))?;
        if read == 0 {
            break;
        }

        let data = &block[..read];
        hasher.update(data);
        encoder
            .write_all(data)
            .map_err(|e| format!("Error while writing a streamed object: {}", e))?;
        read_total += read as u64;

        form.update(data)?;
    }

    let buf_writer =
        encoder.finish().map_err(|e| format!("Error while finishing a streamed object: {}", e))?;
    let temp_file = buf_writer
        .into_inner()
        .map_err(|e| format!("Error while flushing a streamed object: {}", e.into_error()))?;
    if file_utils::fsync_enabled() {
        temp_file
            .sync_all()
            .map_err(|e| format!("Error while syncing a streamed object: {}", e))?;
    }
    // Close the handle before the caller renames it (renaming an open file fails on Windows).
    drop(temp_file);

    Ok(StreamOutcome { read_total, hash: hasher.finalize().to_hex().to_string(), form })
}

/// Whether an ingest should persist the objects it produces (`load`, `park`) or only compute
/// their hashes (`stocktake`, `diff`'s change classification — read-only paths that must not
/// mutate the object store).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IngestMode {
    /// Store every chunk and the recipe (the `load`/`park` path).
    Store,

    /// Compute the recipe hash and chunk hashes without writing anything (the read-only
    /// stocktake/diff classification path). A changed giant is re-chunked to learn its new recipe
    /// hash, but no chunk or recipe object is written — read paths never mutate the store.
    ComputeOnly,
}

/// The result of ingesting an on-disk file: the identity the inventory/tree records for it, plus
/// (for a small file) the built-but-unstored blob the caller stores or drops.
pub struct IngestedFile {
    /// The recipe hash (chunked file) or blob hash (small file) — the inventory entry's hash.
    pub hash: String,

    /// The assembled file size (chunked) or the blob byte length (small file).
    pub file_size: u64,

    /// The entry type, upgraded to a `*Chunked` variant when the file was chunked.
    pub item_type: DirEntryType,

    /// For a small file, the built blob object the caller stores (deferred, as before) or drops
    /// (read-only stocktake). `None` for a chunked file — its chunks and recipe were handled per
    /// the ingest mode already (nothing is left for the caller to store).
    pub deferred: Option<crate::model::object::loose_object::LooseObject>,
}

/// How many bytes of chunk payload to buffer before fanning a batch out for hashing/storage. A
/// bound on the peak memory the chunk pipeline holds beyond the streaming window — independent of
/// the file size.
const CHUNK_FANOUT_BATCH_BYTES: usize = 32 * 1024 * 1024;

/// How much the streaming buffer may accumulate behind the read cursor before it is compacted
/// (front bytes dropped). Keeps the buffer bounded to roughly this plus one max chunk.
const CHUNK_BUFFER_COMPACT_BYTES: usize = chunk_utils::CHUNK_THRESHOLD_BYTES;

/// Ingest an on-disk file into the object store the chunk-aware way: a file whose hashed content
/// is at or above `CHUNK_THRESHOLD_BYTES` becomes a recipe plus chunks; below it, an ordinary
/// blob. Classification is pinned to the bytes actually read — a bounded look-ahead over the file
/// itself, never a pre-read `stat` — so a file that grows across the threshold during the read is
/// classified by its true content, closing the TOCTOU a stat-then-read would open (review W5).
///
/// Memory is bounded regardless of file size: a small file is read whole (below the threshold, so
/// bounded by it); a large file streams through a rolling window plus a bounded fan-out batch, and
/// the whole file is never resident at once.
///
/// # Arguments
/// * `file_name`  - The name of the file (for error messages).
/// * `entry_path` - The path to the file.
/// * `item_type`  - The file's entry type (normal/executable/symlink). A symlink is never chunked.
/// * `mode`       - Whether to store the produced objects or only compute their hashes.
///
/// # Returns
/// * `Ok(IngestedFile)` - The file's identity (and, for a small file, its unstored blob).
/// * `Err(String)`      - If the file could not be read or an object could not be stored.
pub fn ingest_file(
    file_name: &str,
    entry_path: &Path,
    item_type: DirEntryType,
    mode: IngestMode,
) -> Result<IngestedFile, String> {
    // A symlink's content is its (tiny) target path — never chunked, and never large.
    if item_type == DirEntryType::SymbolicLink {
        let blob = get_blob_for_file(file_name, entry_path, &item_type)?;
        let file_size = blob.content.len() as u64;
        let object = LooseObjectBuilder::build_blob(&blob);

        return Ok(IngestedFile {
            hash: object.hash.clone(),
            file_size,
            item_type,
            deferred: Some(object),
        });
    }

    let file = std::fs::File::open(entry_path)
        .map_err(|e| format!("Error while opening file \"{}\": {}", file_name, e))?;
    let mut reader = std::io::BufReader::new(file);

    // Look-ahead: buffer up to the threshold while reading. If EOF arrives first, the hashed
    // content is below the threshold → an ordinary blob (built from exactly the bytes read).
    let threshold = chunk_utils::CHUNK_THRESHOLD_BYTES;
    let mut buffer = read_up_to(&mut reader, threshold, file_name)?;

    if buffer.len() < threshold {
        // Below the threshold: an ordinary blob. This holds the whole (small) file in memory,
        // bounded by the threshold, exactly as before chunking existed.
        let blob = Blob { content: buffer };
        let file_size = blob.content.len() as u64;
        let object = LooseObjectBuilder::build_blob(&blob);

        return Ok(IngestedFile {
            hash: object.hash.clone(),
            file_size,
            item_type,
            deferred: Some(object),
        });
    }

    // At or above the threshold: chunk it. The look-ahead prefix already read becomes the first
    // bytes of the stream; boundary-finding continues from byte 0 (FastCDC restarts its
    // fingerprint at each chunk), so the boundaries are identical to a pure whole-file chunk.
    let mut content_hasher = blake3::Hasher::new();
    let mut recipe_chunks: Vec<RecipeChunk> = Vec::new();
    let mut batch: Vec<Vec<u8>> = Vec::new();
    let mut batch_bytes = 0usize;
    let mut pos = 0usize;
    let mut eof = false;

    loop {
        // Ensure a full look-ahead window (or EOF) so the next boundary is definitive.
        while buffer.len() - pos < chunk_utils::MAX_CHUNK_BYTES && !eof {
            let read = read_up_to(&mut reader, 256 * 1024, file_name)?;
            if read.is_empty() {
                eof = true;
            } else {
                buffer.extend_from_slice(&read);
            }
        }

        if pos >= buffer.len() {
            break;
        }

        let cut = chunk_utils::next_boundary(&buffer[pos..]);
        let chunk_bytes = buffer[pos..pos + cut].to_vec();
        content_hasher.update(&chunk_bytes);
        pos += cut;

        batch_bytes += chunk_bytes.len();
        batch.push(chunk_bytes);

        if batch_bytes >= CHUNK_FANOUT_BATCH_BYTES {
            flush_chunk_batch(&mut batch, &mut recipe_chunks, mode)?;
            batch_bytes = 0;
        }

        // Drop the already-chunked prefix so the buffer stays bounded.
        if pos >= CHUNK_BUFFER_COMPACT_BYTES {
            buffer.drain(..pos);
            pos = 0;
        }
    }

    flush_chunk_batch(&mut batch, &mut recipe_chunks, mode)?;

    let total_size: u64 = recipe_chunks.iter().map(|c| c.size).sum();
    let content_hash = content_hasher.finalize().to_hex().to_string();

    let recipe = Recipe { content_hash, total_size, chunks: recipe_chunks };
    let mut recipe_object = LooseObjectBuilder::build_recipe(&recipe);

    if mode == IngestMode::Store {
        recipe_object.store()?;
    }

    Ok(IngestedFile {
        hash: recipe_object.hash,
        file_size: total_size,
        item_type: item_type.to_chunked(),
        deferred: None,
    })
}

/// Hash an on-disk file the way an inventory entry of type `entry_type` records it, to re-prove
/// that the file still holds that entry's content after its stat missed. This is the only place a
/// file's content is compared with an entry's by hash, so every re-prover agrees with every other.
///
/// The representation comes from the entry, not from the file's size: a symlink entry hashes its
/// link target, a `*Chunked` entry its recipe, and any other entry a plain blob of the whole file,
/// at any size. Size-based chunking (see [`ingest_file`]) must not decide this, since an entry
/// can hold a plain blob of any size (`git import` stores every git blob plain), and comparing a
/// recipe hash with it would report an unchanged file as modified.
///
/// A file that became a symlink, or a symlink that became a file, never matches: a link's
/// content and a file's content are different things, so neither can prove the other.
///
/// Nothing is written to the object store.
///
/// # Arguments
/// * `file_name`    - The name of the file (for error messages).
/// * `entry_path`   - The path to the file.
/// * `entry_type`   - The type the entry records.
/// * `current_type` - The file's current on-disk kind, from a fresh stat.
///
/// # Returns
/// * `Ok(Some(HashedAsEntry))` - The file's hash in the entry's representation.
/// * `Ok(None)`                - The file cannot hold the entry's content: it changed between a
///   symlink and a file, or its length changed while it was read.
/// * `Err(String)`             - If the file could not be read.
pub fn hash_file_as_entry(
    file_name: &str,
    entry_path: &Path,
    entry_type: DirEntryType,
    current_type: DirEntryType,
) -> Result<Option<HashedAsEntry>, String> {
    let entry_is_link = entry_type == DirEntryType::SymbolicLink;
    if entry_is_link != (current_type == DirEntryType::SymbolicLink) {
        return Ok(None);
    }

    if entry_is_link {
        let blob = get_blob_for_file(file_name, entry_path, &entry_type)?;
        let file_size = blob.content.len() as u64;
        let object = LooseObjectBuilder::build_blob(&blob);

        return Ok(Some(HashedAsEntry {
            hash: object.hash.clone(),
            file_size,
            blob: Some(object),
        }));
    }

    if entry_type.is_chunked() {
        // Below the threshold this yields a blob hash, which can never equal a recipe's: the
        // file shrank, so its content changed.
        let ingested = ingest_file(
            file_name,
            entry_path,
            current_type.on_disk_kind(),
            IngestMode::ComputeOnly,
        )?;

        return Ok(Some(HashedAsEntry {
            hash: ingested.hash,
            file_size: ingested.file_size,
            blob: None,
        }));
    }

    hash_file_as_plain_blob(file_name, entry_path)
}

/// A file's hash in an entry's representation (see [`hash_file_as_entry`]).
pub struct HashedAsEntry {
    /// The hash.
    pub hash: String,

    /// The size an entry records for this content: a symlink's target length, a file's length.
    pub file_size: u64,

    /// The built-but-unstored blob, when the file was read whole to hash it (a symlink, or a plain
    /// file below the chunk threshold), so a writer can heal a blob missing from the store. `None`
    /// for a chunked entry or a streamed large plain file.
    pub blob: Option<crate::model::object::loose_object::LooseObject>,
}

/// The hash a plain blob of the whole file has. A file below the chunk threshold is read whole
/// and its blob built, exactly as [`ingest_file`] does; a larger one is streamed, so memory stays
/// bounded, into the same hash [`LooseObjectBuilder::build_blob`] would give its bytes.
///
/// # Returns
/// * `Ok(Some(HashedAsEntry))` - The hash.
/// * `Ok(None)`                - The file's length changed while it was read, so no consistent
///   content was seen and nothing can be proven.
/// * `Err(String)`             - If the file could not be read.
fn hash_file_as_plain_blob(
    file_name: &str,
    entry_path: &Path,
) -> Result<Option<HashedAsEntry>, String> {
    let failed = |e: std::io::Error| format!("Error while reading file \"{}\": {}", file_name, e);
    let mut file = std::fs::File::open(entry_path).map_err(failed)?;
    let length = file.metadata().map_err(failed)?.len();

    if length < chunk_utils::CHUNK_THRESHOLD_BYTES as u64 {
        let mut content = Vec::with_capacity(length as usize);
        file.read_to_end(&mut content).map_err(failed)?;
        if content.len() as u64 != length {
            return Ok(None);
        }

        let object = LooseObjectBuilder::build_blob(&Blob { content });

        return Ok(Some(HashedAsEntry {
            hash: object.hash.clone(),
            file_size: length,
            blob: Some(object),
        }));
    }

    // The blob object's bytes: the loose-object header over the blob content, which is the blob
    // version followed by the raw file bytes. See `LooseObjectBuilder::build_blob`.
    let blob_version = byte_utils::number_to_vlq_bytes(
        crate::enums::object::blob_version::BlobVersion::latest().get_code(),
    );
    let mut header: Vec<u8> = Vec::new();
    header.extend(byte_utils::number_to_vlq_bytes(
        crate::enums::object::loose_object_version::LooseObjectVersion::latest().get_code(),
    ));
    header.extend(byte_utils::number_to_vlq_bytes(ObjectType::Blob.get_code()));
    header.extend(byte_utils::number_to_vlq_bytes(blob_version.len() as u64 + length));
    push_null(&mut header);
    header.extend(blob_version);

    let mut hasher = blake3::Hasher::new();
    hasher.update(&header);

    let mut buffer = vec![0u8; 256 * 1024];
    let mut read_total = 0u64;
    loop {
        let read = file.read(&mut buffer).map_err(failed)?;
        if read == 0 {
            break;
        }
        read_total += read as u64;
        hasher.update(&buffer[..read]);
    }

    if read_total != length {
        return Ok(None);
    }

    Ok(Some(HashedAsEntry {
        hash: hasher.finalize().to_hex().to_string(),
        file_size: length,
        blob: None,
    }))
}

/// Hash (and, in `Store` mode, store) a batch of chunks in parallel, appending their
/// `(hash, size)` to `recipe_chunks` in the batch's order. The batch is drained.
fn flush_chunk_batch(
    batch: &mut Vec<Vec<u8>>,
    recipe_chunks: &mut Vec<RecipeChunk>,
    mode: IngestMode,
) -> Result<(), String> {
    if batch.is_empty() {
        return Ok(());
    }

    // The expensive per-chunk work (Blake3, zstd, IO) fans out over the shared idiom; results are
    // returned in the batch's order so the recipe's chunk list stays correctly ordered.
    let results = fanout_utils::fanout_map(batch, |chunk_bytes| -> Result<RecipeChunk, String> {
        let mut object = LooseObjectBuilder::build_chunk(&Chunk { content: chunk_bytes.clone() });
        let hash = object.hash.clone();
        let size = chunk_bytes.len() as u64;

        if mode == IngestMode::Store {
            object.store()?;
        }

        Ok(RecipeChunk { hash, size })
    });

    for result in results {
        recipe_chunks.push(result?);
    }

    batch.clear();
    Ok(())
}

/// Read up to `limit` bytes from `reader` into a fresh buffer, returning fewer only at EOF.
///
/// The buffer grows only to what is actually read (`Read::take` + `read_to_end`'s ordinary
/// amortized-growth allocation), never pre-allocated and zero-filled to `limit` up front. This
/// runs at least once per ingested file — the very first call is always `limit =
/// CHUNK_THRESHOLD_BYTES` (8 MiB) regardless of the file's real size — so a fixed-size
/// pre-allocation here would cost every file ingested (times however many run in parallel), not
/// just the ones that actually turn out large.
fn read_up_to(reader: &mut impl Read, limit: usize, file_name: &str) -> Result<Vec<u8>, String> {
    let mut buffer = Vec::new();

    reader
        .take(limit as u64)
        .read_to_end(&mut buffer)
        .map_err(|e| format!("Error while reading file \"{}\": {}", file_name, e))?;

    Ok(buffer)
}

/// Assemble a chunked file's bytes from its recipe, streaming each chunk to `writer` in order and
/// verifying `Blake3(assembled) == recipe.content_hash` as it goes. The `content_hash` is
/// untrusted until this check passes: a recipe whose declared content hash disagrees with the
/// bytes its own chunks assemble to fails here (a checkout DoS on that one file, never silent
/// corruption — every chunk still content-addresses).
///
/// Memory is bounded to one chunk at a time (`<= MAX_CHUNK_BYTES`), never the whole file.
///
/// # Arguments
/// * `recipe_hash` - The hash of the recipe to assemble.
/// * `writer`      - The sink for the assembled bytes.
///
/// # Returns
/// * `Ok(u64)`     - The number of bytes written (the assembled file size).
/// * `Err(String)` - If a chunk is missing/corrupt, or the assembled hash mismatches.
pub fn assemble_chunked_file(
    recipe_hash: &str,
    writer: &mut impl std::io::Write,
) -> Result<u64, String> {
    let recipe = load_recipe(recipe_hash)?;

    let mut hasher = blake3::Hasher::new();
    let mut written = 0u64;

    for chunk in &recipe.chunks {
        let bytes = load_chunk(&chunk.hash)?.content;

        hasher.update(&bytes);
        writer
            .write_all(&bytes)
            .map_err(|e| format!("Error while assembling chunked file {}: {}", recipe_hash, e))?;
        written += bytes.len() as u64;
    }

    let assembled = hasher.finalize().to_hex().to_string();
    if assembled != recipe.content_hash {
        return Err(format!(
            "Chunked file {} failed integrity: its chunks assemble to {}, not the recipe's declared content hash {}.",
            recipe_hash, assembled, recipe.content_hash
        ));
    }

    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::globals::StorageRootScope;
    use std::path::PathBuf;

    /// A fresh warehouse root for one test, entered as the active storage-root scope for its
    /// lifetime (mirrors the `gc_utils` test fixture).
    struct Scratch {
        _scope: StorageRootScope,
        root: PathBuf,
    }

    impl Scratch {
        fn new(name: &str) -> Scratch {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "forklift-object-test-{}-{}-{}",
                name,
                std::process::id(),
                id
            ));
            let _ = file_utils::remove_dir_all(&root);
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let scope = StorageRootScope::enter(&root);
            Scratch { _scope: scope, root }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = file_utils::remove_dir_all(&self.root);
        }
    }

    fn store_chunk(content: &[u8]) -> String {
        let mut object = LooseObjectBuilder::build_chunk(&Chunk { content: content.to_vec() });
        object.store().unwrap();
        object.hash
    }

    fn store_recipe(content_hash: &str, chunks: &[(String, u64)]) -> String {
        let total_size = chunks.iter().map(|(_, size)| *size).sum();
        let recipe = Recipe {
            content_hash: content_hash.to_string(),
            total_size,
            chunks: chunks.iter().map(|(h, s)| RecipeChunk { hash: h.clone(), size: *s }).collect(),
        };
        let mut object = LooseObjectBuilder::build_recipe(&recipe);
        object.store().unwrap();
        object.hash
    }

    #[test]
    fn assembly_streams_chunks_and_verifies_the_content_hash() {
        let _scratch = Scratch::new("assemble-ok");

        let a = store_chunk(b"hello ");
        let b = store_chunk(b"world");
        let content_hash = hash_object_bytes(b"hello world"); // Blake3 of the assembled bytes
        let recipe = store_recipe(&content_hash, &[(a, 6), (b, 5)]);

        let mut out = Vec::new();
        let written = assemble_chunked_file(&recipe, &mut out).expect("assembly succeeds");

        assert_eq!(out, b"hello world");
        assert_eq!(written, 11);
    }

    #[test]
    fn assembly_fails_loudly_on_a_wrong_content_hash() {
        // A recipe whose declared content_hash disagrees with what its own chunks assemble to
        // fails at assembly — a checkout DoS on that one file, never silent corruption (each
        // chunk still content-addresses). content_hash is untrusted until assembly re-derives it.
        let _scratch = Scratch::new("assemble-bad-hash");

        let a = store_chunk(b"hello ");
        let b = store_chunk(b"world");
        let recipe = store_recipe(&"f".repeat(64), &[(a, 6), (b, 5)]); // lying content_hash

        let mut out = Vec::new();
        let err =
            assemble_chunked_file(&recipe, &mut out).expect_err("a lying content_hash must fail");
        assert!(err.contains("integrity"), "unexpected error: {}", err);
    }

    #[test]
    fn a_small_file_ingests_as_a_blob_and_a_large_one_as_a_recipe() {
        use std::io::Write;
        let scratch = Scratch::new("ingest-classify");

        // Just below the threshold → a blob.
        let small_path = scratch.root.join("small.bin");
        let small = vec![0x41u8; chunk_utils::CHUNK_THRESHOLD_BYTES - 1];
        std::fs::File::create(&small_path).unwrap().write_all(&small).unwrap();
        let ingested =
            ingest_file("small.bin", &small_path, DirEntryType::Normal, IngestMode::Store).unwrap();
        assert_eq!(ingested.item_type, DirEntryType::Normal, "below the threshold stays a blob");
        assert!(ingested.deferred.is_some(), "a blob is returned unstored for the caller");

        // Exactly at the threshold → a recipe (chunk iff hashed_len >= threshold).
        let big_path = scratch.root.join("big.bin");
        // Incompressible-ish deterministic content so it actually splits into several chunks.
        let mut big = Vec::with_capacity(chunk_utils::CHUNK_THRESHOLD_BYTES);
        let mut state = 0x1234_5678u64;
        while big.len() < chunk_utils::CHUNK_THRESHOLD_BYTES {
            state = state.wrapping_mul(0x2545_F491_4F6C_DD1D).wrapping_add(1);
            big.extend_from_slice(&state.to_le_bytes());
        }
        big.truncate(chunk_utils::CHUNK_THRESHOLD_BYTES);
        std::fs::File::create(&big_path).unwrap().write_all(&big).unwrap();

        let ingested =
            ingest_file("big.bin", &big_path, DirEntryType::Normal, IngestMode::Store).unwrap();
        assert_eq!(
            ingested.item_type,
            DirEntryType::NormalChunked,
            "at the threshold becomes a recipe"
        );
        assert!(ingested.deferred.is_none(), "a chunked file stores its own objects");
        assert_eq!(ingested.file_size, chunk_utils::CHUNK_THRESHOLD_BYTES as u64);

        // Round-trip: assembling the recipe reproduces the exact bytes.
        let mut assembled = Vec::new();
        assemble_chunked_file(&ingested.hash, &mut assembled).unwrap();
        assert_eq!(assembled, big, "assembled bytes are identical to the ingested file");
    }

    /// A deterministic, incompressible-ish file of exactly `len` bytes.
    fn pseudo_random_file(path: &Path, len: usize) -> Vec<u8> {
        let mut content = Vec::with_capacity(len + 8);
        let mut state = 0x9E37_79B9u64;
        while content.len() < len {
            state = state.wrapping_mul(0x2545_F491_4F6C_DD1D).wrapping_add(1);
            content.extend_from_slice(&state.to_le_bytes());
        }
        content.truncate(len);
        std::fs::write(path, &content).unwrap();
        content
    }

    /// A plain entry is re-proved as a plain blob at any size: the streamed hash of a file at or
    /// above the chunk threshold is exactly the hash `build_blob` gives its bytes, so an entry
    /// `git import` stored plain matches its unedited file.
    #[test]
    fn a_large_plain_entry_rehashes_to_the_blob_hash_build_blob_gives() {
        let scratch = Scratch::new("hash-as-plain");
        let path = scratch.root.join("big.bin");
        let content = pseudo_random_file(&path, chunk_utils::CHUNK_THRESHOLD_BYTES + 12_345);

        let expected = LooseObjectBuilder::build_blob(&Blob { content: content.clone() }).hash;
        let hashed =
            hash_file_as_entry("big.bin", &path, DirEntryType::Normal, DirEntryType::Normal)
                .unwrap()
                .unwrap();
        assert_eq!(hashed.hash, expected, "a streamed plain blob must hash as build_blob does");
        assert_eq!(hashed.file_size, content.len() as u64);
        assert!(hashed.blob.is_none(), "a streamed blob is not built");

        let small = scratch.root.join("small.bin");
        let small_content = pseudo_random_file(&small, 1000);
        let hashed =
            hash_file_as_entry("small.bin", &small, DirEntryType::Executable, DirEntryType::Normal)
                .unwrap()
                .unwrap();
        assert_eq!(
            hashed.hash,
            LooseObjectBuilder::build_blob(&Blob { content: small_content }).hash
        );
        assert!(hashed.blob.is_some(), "a small blob is built so a writer can heal it");
    }

    /// A chunked entry is re-proved as a recipe, which is what ingesting the same file gives.
    #[test]
    fn a_chunked_entry_rehashes_to_its_recipe() {
        let scratch = Scratch::new("hash-as-chunked");
        let path = scratch.root.join("big.bin");
        pseudo_random_file(&path, chunk_utils::CHUNK_THRESHOLD_BYTES);

        let ingested =
            ingest_file("big.bin", &path, DirEntryType::Normal, IngestMode::ComputeOnly).unwrap();
        assert_eq!(ingested.item_type, DirEntryType::NormalChunked);
        let hashed = hash_file_as_entry(
            "big.bin",
            &path,
            DirEntryType::ExecutableChunked,
            DirEntryType::Executable,
        )
        .unwrap()
        .unwrap();
        assert_eq!(hashed.hash, ingested.hash);
    }

    /// A file never proves a symlink entry, and a symlink never proves a file entry, even where
    /// the link's target string equals the file's bytes.
    #[cfg(unix)]
    #[test]
    fn a_symlink_and_a_file_never_prove_each_other() {
        let scratch = Scratch::new("hash-as-flip");
        let file = scratch.root.join("file");
        std::fs::write(&file, "target").unwrap();
        let link = scratch.root.join("link");
        std::os::unix::fs::symlink("target", &link).unwrap();

        assert!(
            hash_file_as_entry("link", &link, DirEntryType::Normal, DirEntryType::SymbolicLink)
                .unwrap()
                .is_none()
        );
        assert!(
            hash_file_as_entry("file", &file, DirEntryType::SymbolicLink, DirEntryType::Normal)
                .unwrap()
                .is_none()
        );

        let as_link = hash_file_as_entry(
            "link",
            &link,
            DirEntryType::SymbolicLink,
            DirEntryType::SymbolicLink,
        )
        .unwrap()
        .unwrap();
        let as_file = hash_file_as_entry("file", &file, DirEntryType::Normal, DirEntryType::Normal)
            .unwrap()
            .unwrap();
        assert_eq!(
            as_link.hash, as_file.hash,
            "sanity: the link target and the file hold the same bytes"
        );
    }

    #[test]
    fn compute_only_ingest_writes_nothing_to_the_store() {
        use std::io::Write;
        let scratch = Scratch::new("ingest-compute-only");

        let big_path = scratch.root.join("big.bin");
        let mut big = Vec::with_capacity(chunk_utils::CHUNK_THRESHOLD_BYTES + 100);
        let mut state = 0x9E37_79B9u64;
        while big.len() < chunk_utils::CHUNK_THRESHOLD_BYTES + 100 {
            state = state.wrapping_mul(0x2545_F491_4F6C_DD1D).wrapping_add(1);
            big.extend_from_slice(&state.to_le_bytes());
        }
        std::fs::File::create(&big_path).unwrap().write_all(&big).unwrap();

        let ingested =
            ingest_file("big.bin", &big_path, DirEntryType::Normal, IngestMode::ComputeOnly)
                .unwrap();
        assert_eq!(ingested.item_type, DirEntryType::NormalChunked);
        // Nothing was written — the recipe it computed is not in the store (read-only stocktake).
        assert!(
            !file_utils::does_object_exist(&ingested.hash).unwrap(),
            "ComputeOnly must not write the recipe"
        );
    }

    #[test]
    fn identical_large_files_share_every_chunk_and_recipe() {
        use std::io::Write;
        let scratch = Scratch::new("ingest-dedup");

        let mut content = Vec::with_capacity(chunk_utils::CHUNK_THRESHOLD_BYTES + 5000);
        let mut state = 0xDEAD_BEEFu64;
        while content.len() < chunk_utils::CHUNK_THRESHOLD_BYTES + 5000 {
            state = state.wrapping_mul(0x2545_F491_4F6C_DD1D).wrapping_add(1);
            content.extend_from_slice(&state.to_le_bytes());
        }

        let a_path = scratch.root.join("a.bin");
        let b_path = scratch.root.join("b.bin");
        std::fs::File::create(&a_path).unwrap().write_all(&content).unwrap();
        std::fs::File::create(&b_path).unwrap().write_all(&content).unwrap();

        let first = ingest_file("a.bin", &a_path, DirEntryType::Normal, IngestMode::Store).unwrap();
        let count_after_first = loose_object_count(&scratch.root);

        let second =
            ingest_file("b.bin", &b_path, DirEntryType::Normal, IngestMode::Store).unwrap();
        let count_after_second = loose_object_count(&scratch.root);

        // Identical content → identical recipe hash → whole-file dedup, and no new chunk objects.
        assert_eq!(first.hash, second.hash, "identical content shares the recipe hash");
        assert_eq!(count_after_first, count_after_second, "no new objects for identical content");
    }

    /// The whole-object ceiling refuses a locally authored over-size **tree** on the way in, with
    /// an honest message that names the limit and the practical bound (a huge single directory).
    /// A pre-existing giant is never re-authored, so this gates only new authorship.
    #[test]
    fn store_refuses_an_over_ceiling_tree_on_write() {
        use crate::model::object::loose_object::LooseObject;
        let _scratch = Scratch::new("ceiling-write-tree");

        // The ceiling check runs before the object is hashed or written, so the (dummy) hash is
        // never consulted — a cheap zeroed buffer one byte over the ceiling is enough.
        let mut giant = LooseObject {
            content: vec![0u8; MAX_OBJECT_BYTES + 1],
            object_type: ObjectType::Tree,
            hash: "0".repeat(64),
        };

        let err = giant.store().expect_err("an over-ceiling tree must be refused on write");
        assert!(err.contains("whole-object ceiling"), "names the limit: {}", err);
        assert!(err.contains("directory"), "names the practical bound for a tree: {}", err);
    }

    /// The same ceiling refuses a locally authored over-size **recipe**, with the recipe-specific
    /// bound (an un-representably large chunked file).
    #[test]
    fn store_refuses_an_over_ceiling_recipe_on_write() {
        use crate::model::object::loose_object::LooseObject;
        let _scratch = Scratch::new("ceiling-write-recipe");

        let mut giant = LooseObject {
            content: vec![0u8; MAX_OBJECT_BYTES + 1],
            object_type: ObjectType::Recipe,
            hash: "0".repeat(64),
        };

        let err = giant.store().expect_err("an over-ceiling recipe must be refused on write");
        assert!(err.contains("whole-object ceiling"), "names the limit: {}", err);
        assert!(err.contains("chunked file"), "names the practical bound for a recipe: {}", err);
    }

    /// `check_object_ceiling` accepts anything at or below the ceiling — the write-path fast path
    /// that never allocates a giant to learn it is fine.
    #[test]
    fn check_object_ceiling_accepts_up_to_the_limit() {
        assert!(check_object_ceiling(&ObjectType::Tree, MAX_OBJECT_BYTES).is_ok());
        assert!(check_object_ceiling(&ObjectType::Recipe, 0).is_ok());
        assert!(check_object_ceiling(&ObjectType::Tree, MAX_OBJECT_BYTES + 1).is_err());
    }

    /// A large (streamed) object round-trips: it is hashed and zstd-encoded to a temp file, then
    /// promoted, and reads back byte-identical — memory bounded, never the whole object at once.
    #[test]
    fn store_object_stream_round_trips_a_large_object() {
        let _scratch = Scratch::new("stream-roundtrip");

        // A real blob object above the streaming threshold (so the stream path is taken and its
        // header parses as a non-chunk type).
        let content = vec![0x5Au8; STREAM_STORE_THRESHOLD_BYTES + 500_000];
        let object = LooseObjectBuilder::build_blob(&Blob { content });
        let raw = object.content.clone();

        let mut reader = std::io::Cursor::new(raw.clone());
        let stored = store_object_stream(&object.hash, &mut reader, raw.len() as u64).unwrap();
        assert!(stored, "the object was newly stored");

        assert_eq!(file_utils::retrieve_object_by_hash(&object.hash).unwrap(), raw);

        // Storing it again is an idempotent skip — nothing new written.
        let mut reader = std::io::Cursor::new(raw.clone());
        let stored = store_object_stream(&object.hash, &mut reader, raw.len() as u64).unwrap();
        assert!(!stored, "an already-present object is skipped");
    }

    /// The most a streamed blob may hold at its peak, whatever its size, in memory the counting
    /// allocator sees (not zstd's C-side context), with room to spare over the measured ~170 KiB.
    const STREAMED_BLOB_PEAK_BYTES: usize = 512 * 1024;

    /// The multiple of its bytes a streamed tree of many entries may hold at its peak: the bytes, in
    /// a buffer that doubles as it grows, and next to nothing beside them. A tree is checked where
    /// it lies, so nothing is built.
    const STREAMED_TREE_FACTOR: usize = 2;

    /// The multiple of its bytes a streamed recipe may hold at its peak: the bytes, the parsed
    /// value and the rebuilt bytes compared against them. Measured at about four.
    const STREAMED_RECIPE_FACTOR: usize = 5;

    /// The multiple of its bytes a parsed tree may hold, its bytes not included. Measured at 2.5,
    /// and at 2.7 with the shortest names, whose parsed entries outweigh their bytes most.
    const PARSED_TREE_FACTOR: usize = 3;

    /// The streaming store's memory bound, measured: a blob streams in memory that does not
    /// grow with its size, a tree of many entries holds little beside the buffer of its bytes, and a
    /// recipe, which is parsed whole, holds about four times its bytes. A caller that needs the
    /// tree itself holds it at up to [`PARSED_TREE_FACTOR`] times its bytes.
    ///
    /// Revert: have `enforce_structured_body` parse a tree instead of checking it → the streamed
    /// tree is past its bound.
    #[test]
    fn store_object_stream_holds_the_memory_its_doc_states() {
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::model::tree_item::TreeItem;

        let streamed_peak = |name: &str, raw: &[u8], hash: &str| {
            let _scratch = Scratch::new(name);
            let mut reader = std::io::Cursor::new(raw);
            let (stored, peak) = crate::util::peak_alloc::measure(|| {
                store_object_stream(hash, &mut reader, raw.len() as u64)
            });
            assert_eq!(stored, Ok(true), "{} streams", name);
            peak
        };
        let assert_parsed_within =
            |case: &str, object: &crate::model::object::loose_object::LooseObject| {
                let (tree, peak) = crate::util::peak_alloc::measure(|| {
                    parse_tree_bytes(&object.hash, &object.content)
                });
                assert!(tree.is_ok(), "the tree parses");
                crate::util::peak_alloc::assert_within(
                    "a parsed tree",
                    case,
                    object.content.len(),
                    peak,
                    PARSED_TREE_FACTOR,
                    1 << 20,
                );
            };

        // A blob is hashed and compressed as it arrives, so what it holds does not grow with its
        // size: measured at about 170 KiB for both sizes. The zstd encoder's own allocations are
        // C-side and not counted.
        let mut blob_peaks = Vec::new();
        for extra in [1 << 20, 8 << 20] {
            let object = LooseObjectBuilder::build_blob(&Blob {
                content: vec![0x3Cu8; STREAM_STORE_THRESHOLD_BYTES + extra],
            });
            let peak = streamed_peak("stream-bound-blob", &object.content, &object.hash);
            crate::util::peak_alloc::assert_within(
                "a streamed blob",
                "a blob",
                0,
                peak,
                0,
                STREAMED_BLOB_PEAK_BYTES,
            );
            blob_peaks.push(peak);
        }
        assert!(
            blob_peaks[1] <= blob_peaks[0] + 16 * 1024,
            "a streamed blob's memory grew with its size: {:?} for bodies 1 MiB and 8 MiB above the threshold",
            blob_peaks
        );

        let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        for index in 0..60_000 {
            tree.add_child(TreeItem::new(
                format!("entry-{:08}", index),
                format!("{:064x}", index),
                DirEntryType::Normal,
            ));
        }
        let object = LooseObjectBuilder::build_tree(&tree);
        assert!(
            object.content.len() > STREAM_STORE_THRESHOLD_BYTES,
            "the tree is large enough to stream"
        );
        let peak = streamed_peak("stream-bound-tree", &object.content, &object.hash);
        crate::util::peak_alloc::assert_within(
            "a streamed tree",
            "60,000 entries",
            object.content.len(),
            peak,
            STREAMED_TREE_FACTOR,
            1 << 20,
        );
        assert_parsed_within("60,000 entries", &object);

        // The shortest names a tree can hold, where each parsed entry outweighs its bytes most.
        let short_name = |mut index: usize| {
            let mut name = String::new();
            loop {
                name.push(char::from(b"abcdefghijklmnopqrstuvwxyz0123456789"[index % 36]));
                index /= 36;
                if index == 0 {
                    return name;
                }
            }
        };
        let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        for index in 0..240_000 {
            tree.add_child(TreeItem::new(
                short_name(index),
                format!("{:064x}", index),
                DirEntryType::Normal,
            ));
        }
        let object = LooseObjectBuilder::build_tree(&tree);
        assert!(
            object.content.len() > STREAM_STORE_THRESHOLD_BYTES,
            "the short-named tree is large enough to stream"
        );
        let peak = streamed_peak("stream-bound-short-tree", &object.content, &object.hash);
        crate::util::peak_alloc::assert_within(
            "a streamed tree",
            "240,000 short names",
            object.content.len(),
            peak,
            STREAMED_TREE_FACTOR,
            1 << 20,
        );
        assert_parsed_within("240,000 short names", &object);

        let chunks = (0..200_000u64)
            .map(|index| RecipeChunk { hash: format!("{:064x}", index), size: 1000 })
            .collect();
        let recipe =
            Recipe { content_hash: format!("{:064x}", 7), total_size: 200_000 * 1000, chunks };
        let object = LooseObjectBuilder::build_recipe(&recipe);
        assert!(
            object.content.len() > STREAM_STORE_THRESHOLD_BYTES,
            "the recipe is large enough to stream"
        );
        let peak = streamed_peak("stream-bound-recipe", &object.content, &object.hash);
        crate::util::peak_alloc::assert_within(
            "a streamed recipe",
            "200,000 chunks",
            object.content.len(),
            peak,
            STREAMED_RECIPE_FACTOR,
            1 << 20,
        );
    }

    /// Fire-site d (durable-taint wiring): `store_object_stream`'s own promote-then-sync — the
    /// same fire-site class `write_file_atomically`'s immediate branch belongs to, wired through
    /// the same shared helper. Reverting `file_utils::sync_dir_or_taint` back to a bare
    /// `file_utils::sync_dir(folder_path)?` call kills this test: no taint file would exist to
    /// read back.
    #[test]
    #[cfg(unix)]
    fn store_object_stream_dir_sync_failure_taints_the_single_final_path_once_activated() {
        use crate::util::file_utils::SyncDirFaultGuard;
        use crate::util::taint_utils;

        let _serial = taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        taint_utils::activate();

        let scratch = Scratch::new("stream-taint");
        let forklift = crate::globals::forklift_root();

        let content = vec![0x77u8; STREAM_STORE_THRESHOLD_BYTES + 10_000];
        let object = LooseObjectBuilder::build_blob(&Blob { content });
        let raw = object.content.clone();

        // Needle on this object's own shard folder (`objects/<2-hex-prefix>`) — unique enough not
        // to collide with the scratch root's own name.
        let needle = format!("objects{}{}", std::path::MAIN_SEPARATOR, &object.hash[0..2]);
        let _guard = SyncDirFaultGuard::failing(&needle);

        let mut reader = std::io::Cursor::new(raw.clone());
        let error = store_object_stream(&object.hash, &mut reader, raw.len() as u64)
            .expect_err("a blocked directory sync must fail the promote");
        assert!(error.contains("injected directory-sync failure"), "got: {}", error);

        let (folder, file_name) = file_utils::get_path_for_object(&object.hash).unwrap();
        let final_path = std::path::Path::new(&folder).join(&file_name);
        assert!(
            final_path.exists(),
            "the rename must have landed before the directory sync failed"
        );

        let state = taint_utils::read_taints(&forklift).unwrap();
        let expected: std::collections::BTreeSet<PathBuf> =
            [final_path.strip_prefix(&forklift).unwrap().to_path_buf()].into_iter().collect();
        assert_eq!(
            state.recorded, expected,
            "the taint must record exactly the single final path, root-relative"
        );

        drop(scratch);
    }

    /// A taint already standing refuses a streamed object before its rename: nothing lands, and
    /// the temp file goes.
    /// Revert: drop the check before the rename → the object lands (the re-check after the sync
    /// still refuses) → red. Revert: keep the temp on the refusal → red.
    #[test]
    fn store_object_stream_refuses_under_a_standing_taint_and_leaves_nothing() {
        use crate::util::taint_utils;

        let _serial = taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        taint_utils::activate();

        let scratch = Scratch::new("stream-standing-taint");
        let taint = crate::globals::forklift_root().join("taint");
        std::fs::create_dir_all(&taint).unwrap();
        std::fs::write(
            taint.join("taint-99999-0"),
            taint_utils::taint_file_bytes(["objects/zz/preexisting"]),
        )
        .unwrap();

        let content = vec![0x33u8; STREAM_STORE_THRESHOLD_BYTES + 10_000];
        let object = LooseObjectBuilder::build_blob(&Blob { content });
        let raw = object.content.clone();

        let mut reader = std::io::Cursor::new(raw.clone());
        let error = store_object_stream(&object.hash, &mut reader, raw.len() as u64)
            .expect_err("a standing taint must refuse the promote");
        assert!(error.contains(taint_utils::GATE_TAINT_MARKER), "got: {}", error);

        let (folder, file_name) = file_utils::get_path_for_object(&object.hash).unwrap();
        assert!(
            !std::path::Path::new(&folder).join(&file_name).exists(),
            "a refused promote renames nothing"
        );
        assert!(no_temp_files_left(&scratch.root), "the temp file must be cleaned up");
    }

    /// A presence check that fails after the stream reached its temp removes the temp, as every
    /// other refusal does.
    /// Revert: hand the temp off before the presence check → the temp stays → red.
    #[test]
    fn store_object_stream_removes_its_temp_when_the_presence_check_fails() {
        use crate::util::taint_utils;

        let _serial = taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        taint_utils::activate();

        let scratch = Scratch::new("stream-presence-fails");
        let content = vec![0x44u8; STREAM_STORE_THRESHOLD_BYTES + 10_000];
        let object = LooseObjectBuilder::build_blob(&Blob { content });
        let raw = object.content.clone();

        // The in-memory gate makes the loose-path presence check refuse.
        let unrelated =
            crate::globals::forklift_root().join("objects").join("ff").join("unrelated");
        taint_utils::record_taint(&[unrelated.as_path()]).unwrap();

        let mut reader = std::io::Cursor::new(raw.clone());
        let error = store_object_stream(&object.hash, &mut reader, raw.len() as u64)
            .expect_err("a failed presence check must refuse the store");
        assert!(error.contains(taint_utils::GATE_TAINT_MARKER), "got: {}", error);

        let (folder, file_name) = file_utils::get_path_for_object(&object.hash).unwrap();
        assert!(std::path::Path::new(&folder).is_dir(), "the stream reached its fan-out folder");
        assert!(!std::path::Path::new(&folder).join(&file_name).exists(), "nothing landed");
        assert!(no_temp_files_left(&scratch.root), "the temp file must be cleaned up");
    }

    /// A streamed object whose bytes do not match the claimed hash is refused, nothing lands, and
    /// the temp file is cleaned up — the streaming twin of `store_object_bytes`'s hash check, the
    /// defense that catches an under-ceiling declared-length lie without ever buffering the object.
    #[test]
    fn store_object_stream_refuses_a_hash_mismatch_and_leaves_nothing() {
        let _scratch = Scratch::new("stream-mismatch");

        let content = vec![0x11u8; STREAM_STORE_THRESHOLD_BYTES + 100_000];
        let object = LooseObjectBuilder::build_blob(&Blob { content });
        let raw = object.content.clone();
        let wrong_hash = hash_object_bytes(b"a different object entirely");

        let mut reader = std::io::Cursor::new(raw.clone());
        let err = store_object_stream(&wrong_hash, &mut reader, raw.len() as u64)
            .expect_err("a hash mismatch must be refused");
        assert!(err.contains("does not match its claimed hash"), "{}", err);

        assert!(
            !file_utils::does_object_exist(&wrong_hash).unwrap(),
            "nothing unverified may land"
        );
        assert!(no_temp_files_left(&_scratch.root), "the temp file must be cleaned up");
    }

    /// A `Chunk`-typed object that reaches the streaming path with a payload above the per-chunk
    /// ceiling is refused mid-stream — the streaming enforcement of W2, so a hand-crafted bundle
    /// cannot slip an over-size chunk past the buffered check by making it large enough to stream.
    #[test]
    fn store_object_stream_refuses_an_over_ceiling_chunk() {
        let _scratch = Scratch::new("stream-chunk-ceiling");

        let over = vec![0x22u8; chunk_utils::MAX_CHUNK_BYTES + 100_000];
        let object = LooseObjectBuilder::build_chunk(&Chunk { content: over });
        let raw = object.content.clone();

        let mut reader = std::io::Cursor::new(raw.clone());
        let err = store_object_stream(&object.hash, &mut reader, raw.len() as u64)
            .expect_err("an over-ceiling chunk must be refused");
        assert!(err.contains("chunk ceiling"), "{}", err);
        assert!(
            !file_utils::does_object_exist(&object.hash).unwrap(),
            "nothing unverified may land"
        );
        assert!(no_temp_files_left(&_scratch.root), "the temp file must be cleaned up");
    }

    /// `object`'s bytes with their loose object version replaced by `version` (a single VLQ byte),
    /// and the hash of the result, so the object is content-addressed correctly but unreadable.
    fn with_version(
        object: &crate::model::object::loose_object::LooseObject,
        version: u8,
    ) -> (String, Vec<u8>) {
        assert!(version < 0x80, "a single-byte VLQ");
        assert_eq!(object.content[0], 1, "the current loose object version is 1");
        let mut bytes = object.content.clone();
        bytes[0] = version;
        (hash_object_bytes(&bytes), bytes)
    }

    /// The peeked header length is the whole header, version through null, including a content
    /// length that is itself zero and so encodes as a null byte.
    #[test]
    fn peek_object_header_measures_the_whole_header() {
        let blob = LooseObjectBuilder::build_blob(&Blob { content: vec![7u8; 3] });
        assert_eq!(peek_object_header(&blob.content), Ok((ObjectType::Blob, 4)));

        let empty = LooseObjectBuilder::build_blob(&Blob { content: Vec::new() });
        assert_eq!(peek_object_header(&empty.content), Ok((ObjectType::Blob, 4)));

        let long = LooseObjectBuilder::build_blob(&Blob { content: vec![7u8; 300] });
        assert_eq!(
            peek_object_header(&long.content),
            Ok((ObjectType::Blob, 5)),
            "a two-byte length"
        );
    }

    /// An unknown version is its own error, judged as soon as the version is whole, while a
    /// prefix too short to finish the version is only malformed.
    #[test]
    fn peek_object_header_names_an_unknown_version() {
        let blob = LooseObjectBuilder::build_blob(&Blob { content: vec![7u8; 3] });
        let (_, bytes) = with_version(&blob, 2);

        assert_eq!(peek_object_header(&bytes), Err(PeekError::UnknownVersion(2)));
        assert_eq!(peek_object_header(&bytes[..1]), Err(PeekError::UnknownVersion(2)));
        assert_eq!(peek_object_header(&[0x81, 0x01]), Err(PeekError::UnknownVersion(129)));
        assert!(
            matches!(peek_object_header(&[0x81]), Err(PeekError::Malformed(_))),
            "an unfinished version"
        );
        assert!(
            matches!(peek_object_header(&blob.content[..2]), Err(PeekError::Malformed(_))),
            "a known version, cut short"
        );
    }

    /// The buffered store refuses an object of an unknown version, though its hash is right, and
    /// stores the same object at the version this build reads.
    #[test]
    fn store_object_bytes_refuses_an_unknown_version() {
        let _scratch = Scratch::new("store-unknown-version");

        let blob = LooseObjectBuilder::build_blob(&Blob { content: vec![9u8; 64] });
        let (hash, bytes) = with_version(&blob, 2);

        let err =
            store_object_bytes(&hash, &bytes).expect_err("an unknown version must be refused");
        assert!(err.contains("loose object version 2"), "{}", err);
        assert!(!file_utils::does_object_exist(&hash).unwrap(), "nothing unreadable may land");

        assert!(
            store_object_bytes(&blob.hash, &blob.content).unwrap(),
            "the readable version is stored"
        );
    }

    /// The streaming store refuses an object of an unknown version even when its prefix arrives a
    /// byte at a time, so the version is judged from a one-byte prefix, and leaves nothing behind.
    #[test]
    fn store_object_stream_refuses_an_unknown_version() {
        let _scratch = Scratch::new("stream-unknown-version");

        let blob = LooseObjectBuilder::build_blob(&Blob { content: vec![0x44u8; 10_000] });
        let (hash, bytes) = with_version(&blob, 2);

        let mut reader = OneByteAtATime { remaining: &bytes, consumed: 0 };
        let err = store_object_stream(&hash, &mut reader, bytes.len() as u64)
            .expect_err("an unknown version must be refused");
        assert!(err.contains("loose object version 2"), "{}", err);
        assert!(!file_utils::does_object_exist(&hash).unwrap(), "nothing unreadable may land");
        assert!(no_temp_files_left(&_scratch.root), "the temp file must be cleaned up");

        let mut reader = OneByteAtATime { remaining: &blob.content, consumed: 0 };
        assert!(
            store_object_stream(&blob.hash, &mut reader, blob.content.len() as u64).unwrap(),
            "the readable version streams in a byte at a time"
        );
    }

    /// A damaged object whose first byte now reads as an unknown version is reported by the
    /// streaming store as a hash mismatch, as the buffered store reports it, not as one a newer
    /// build wrote.
    ///
    /// Revert: refuse the unknown version mid-stream again → the error names the version.
    #[test]
    fn store_object_stream_reports_a_damaged_version_byte_as_a_hash_mismatch() {
        let _scratch = Scratch::new("stream-damaged-version");

        let blob = LooseObjectBuilder::build_blob(&Blob { content: vec![0x45u8; 100] });
        let (_, damaged) = with_version(&blob, 2);

        let mut reader = OneByteAtATime { remaining: &damaged, consumed: 0 };
        let err = store_object_stream(&blob.hash, &mut reader, damaged.len() as u64)
            .expect_err("damaged bytes must be refused");
        assert!(err.contains("does not match its claimed hash"), "{}", err);

        let err =
            store_object_bytes(&blob.hash, &damaged).expect_err("damaged bytes must be refused");
        assert!(err.contains("does not match its claimed hash"), "{}", err);
    }

    /// A loose header around `body`, as `LooseObjectBuilder` writes one.
    fn wrap(object_type: ObjectType, body: &[u8]) -> Vec<u8> {
        let mut bytes = byte_utils::number_to_vlq_bytes(LooseObjectVersion::latest().get_code());
        bytes.extend(byte_utils::number_to_vlq_bytes(object_type.get_code()));
        bytes.extend(byte_utils::number_to_vlq_bytes(body.len() as u64));
        bytes.push(globals::BYTE_NULL);
        bytes.extend_from_slice(body);
        bytes
    }

    /// Respellings of a three-byte blob the builder never writes: a byte before the null, a long
    /// run of them, no null at all, a byte the length does not cover, a byte short of the length,
    /// and an overlong length VLQ.
    fn respelled_blobs() -> Vec<(&'static str, Vec<u8>)> {
        let blob = LooseObjectBuilder::build_blob(&Blob { content: vec![7u8; 3] }).content;
        let header = 4;
        let padded = |pad: &[u8]| [&blob[..header - 1], pad, &blob[header - 1..]].concat();
        let mut overlong = blob[..2].to_vec();
        overlong.extend([blob[2] | 0x80, 0x00]);
        overlong.extend_from_slice(&blob[3..]);

        vec![
            ("padded", padded(b"X")),
            ("long padding", padded(&vec![b'X'; 200 * 1024])),
            ("no null", blob[..header - 1].to_vec()),
            ("trailing byte", [&blob[..], b"!"].concat()),
            ("short body", blob[..blob.len() - 1].to_vec()),
            ("overlong length", overlong),
        ]
    }

    /// The peek holds a header to the parser's rule: the null right after the content length, and
    /// the content length equal to what follows. Only the builder's spelling peeks, and the parser
    /// refuses every respelling the peek refuses.
    ///
    /// Revert: find the null anywhere after the length, or skip the length check → a respelling
    /// peeks as a blob.
    #[test]
    fn peek_object_header_holds_the_header_to_the_parsers_rule() {
        let blob = LooseObjectBuilder::build_blob(&Blob { content: vec![7u8; 3] }).content;
        assert_eq!(peek_object_header(&blob), Ok((ObjectType::Blob, 4)));
        assert!(parser::object::loose_object_parser::parse_blob(&blob).is_ok());

        for (what, bytes) in respelled_blobs() {
            assert!(
                matches!(peek_object_header(&bytes), Err(PeekError::Malformed(_))),
                "{} peeks",
                what
            );
            assert!(
                parser::object::loose_object_parser::parse_blob(&bytes).is_err(),
                "{} parses",
                what
            );
        }

        // An arriving prefix that ends right after the length is not judged yet; one whose next
        // byte is not the null is.
        assert_eq!(
            peek_object_header_prefix(&blob[..3]),
            Ok(PeekedHeader { object_type: ObjectType::Blob, header_len: None, content_length: 4 })
        );
        assert!(matches!(
            peek_object_header_prefix(&[&blob[..3], b"X"].concat()),
            Err(PeekError::Malformed(_))
        ));
    }

    /// The buffered and the streaming store refuse every respelled header alike, however the bytes
    /// arrive, though each respelling's hash is its own; the builder's spelling is stored by both.
    ///
    /// Revert: let a malformed header pass `enforce_header_policy` → the buffered store takes it;
    /// give up peeking a long malformed prefix in `stream_to_temp` → the streaming store takes the
    /// long padding.
    #[test]
    fn both_stores_refuse_a_respelled_header() {
        let _scratch = Scratch::new("respelled-header");

        for (what, bytes) in respelled_blobs() {
            let hash = hash_object_bytes(&bytes);
            let err = store_object_bytes(&hash, &bytes).expect_err(what);
            assert!(err.contains("not a well-formed object"), "{}: {}", what, err);

            let mut reader = OneByteAtATime { remaining: &bytes, consumed: 0 };
            let err = store_object_stream(&hash, &mut reader, bytes.len() as u64).expect_err(what);
            assert!(err.contains("not a well-formed object"), "{}: {}", what, err);
            let err = store_object_stream(&hash, &mut bytes.as_slice(), bytes.len() as u64)
                .expect_err(what);
            assert!(err.contains("not a well-formed object"), "{}: {}", what, err);

            assert!(!file_utils::does_object_exist(&hash).unwrap(), "{} landed", what);
        }
        assert!(no_temp_files_left(&_scratch.root), "the temp files must be cleaned up");

        let blob = LooseObjectBuilder::build_blob(&Blob { content: vec![7u8; 3] });
        let mut reader = OneByteAtATime { remaining: &blob.content, consumed: 0 };
        assert!(store_object_stream(&blob.hash, &mut reader, blob.content.len() as u64).unwrap());
    }

    /// A blob's body starts with its blob version, which the reader decodes; a blob without one,
    /// with one this build does not read, or with one in a second spelling is refused by both
    /// stores, read whole or a byte at a time, as the parser refuses it.
    ///
    /// Revert: let `enforce_header_policy` pass any blob → the buffered store takes them; drop the
    /// blob-head check in `stream_to_temp` → the streaming store does.
    #[test]
    fn both_stores_refuse_a_blob_without_a_known_blob_version() {
        let _scratch = Scratch::new("blob-version");

        let cases = [
            ("no version", wrap(ObjectType::Blob, b"")),
            ("an unknown version", wrap(ObjectType::Blob, &[0x02, 7, 7])),
            ("an overlong version", wrap(ObjectType::Blob, &[0x81, 0x00, 7, 7])),
        ];
        for (what, bytes) in cases {
            assert!(
                parser::object::loose_object_parser::parse_blob(&bytes).is_err(),
                "{} parses",
                what
            );
            let hash = hash_object_bytes(&bytes);
            let err = store_object_bytes(&hash, &bytes).expect_err(what);
            assert!(err.contains("not a well-formed object"), "{}: {}", what, err);
            let mut reader = OneByteAtATime { remaining: &bytes, consumed: 0 };
            let err = store_object_stream(&hash, &mut reader, bytes.len() as u64).expect_err(what);
            assert!(err.contains("not a well-formed object"), "{}: {}", what, err);
            assert!(!file_utils::does_object_exist(&hash).unwrap(), "{} landed", what);
        }

        let empty = LooseObjectBuilder::build_blob(&Blob { content: Vec::new() });
        let mut reader = OneByteAtATime { remaining: &empty.content, consumed: 0 };
        assert!(store_object_stream(&empty.hash, &mut reader, empty.content.len() as u64).unwrap());
    }

    /// A tree whose header declares it past the whole-object ceiling is never held by the form
    /// check, while one under it is. One that ends short of its declared length is refused as
    /// malformed, not as over the ceiling, as the buffered check refuses it; one that runs on past
    /// its declared length is let go of at once.
    ///
    /// Revert: buffer every tree from its header on → the declared-over-ceiling one is held; judge
    /// the ceiling before the declared length → the short one is "over the ceiling"; keep holding
    /// a tree past its declared length → the overrun one is held.
    #[test]
    fn the_form_check_never_holds_a_tree_declared_past_the_ceiling() {
        let header = |body_len: usize| {
            let mut header =
                byte_utils::number_to_vlq_bytes(LooseObjectVersion::latest().get_code());
            header.extend(byte_utils::number_to_vlq_bytes(ObjectType::Tree.get_code()));
            header.extend(byte_utils::number_to_vlq_bytes(body_len as u64));
            header.push(0);
            header
        };

        let mut over = ObjectFormCheck::new("over");
        over.update(&header(MAX_OBJECT_BYTES)).expect("a header");
        over.update(&[0u8; 1024]).expect("some body");
        assert!(
            over.structured.is_none() && over.over_ceiling,
            "a declared-over-ceiling tree is held"
        );
        let err = over.finish().expect_err("short of its declared length");
        assert!(err.contains("declares") && !err.contains("ceiling"), "{}", err);

        let mut under = ObjectFormCheck::new("under");
        under.update(&header(16)).expect("a header");
        assert!(
            under.structured.is_some() && !under.over_ceiling,
            "a small tree is held to be parsed"
        );

        let mut overrun = ObjectFormCheck::new("overrun");
        overrun.update(&header(16)).expect("a header");
        overrun.update(&[0u8; 17]).expect("one byte past its declared length");
        assert!(overrun.structured.is_none(), "a tree past its declared length is held");
        let err = overrun.finish().expect_err("past its declared length");
        assert!(err.contains("declares"), "{}", err);
    }

    /// A tree streamed above the whole-object ceiling is refused only once its bytes are whole and
    /// verified: a short stream reads as truncation, not as policy. (That it is never buffered is
    /// the test above's.)
    ///
    /// Revert: refuse it as soon as the header is read → the short stream reports the ceiling.
    #[test]
    fn store_object_stream_judges_an_over_ceiling_tree_after_its_bytes() {
        let _scratch = Scratch::new("tree-over-ceiling");

        let body_len = MAX_OBJECT_BYTES - 4;
        let mut header = byte_utils::number_to_vlq_bytes(LooseObjectVersion::latest().get_code());
        header.extend(byte_utils::number_to_vlq_bytes(ObjectType::Tree.get_code()));
        header.extend(byte_utils::number_to_vlq_bytes(body_len as u64));
        header.push(0);
        let total = (header.len() + body_len) as u64;
        assert!(total > MAX_OBJECT_BYTES as u64);

        let mut hasher = blake3::Hasher::new();
        hasher.update(&header);
        hasher.update(&vec![0u8; body_len]);
        let hash = hasher.finalize().to_hex().to_string();

        let mut short = std::io::Read::chain(header.as_slice(), std::io::repeat(0).take(1024));
        let err = store_object_stream(&hash, &mut short, total).expect_err("a short stream");
        assert!(err.contains("truncated"), "{}", err);

        let mut whole =
            std::io::Read::chain(header.as_slice(), std::io::repeat(0).take(body_len as u64));
        let err = store_object_stream(&hash, &mut whole, total).expect_err("an over-ceiling tree");
        assert!(err.contains("ceiling"), "{}", err);
        assert!(!file_utils::does_object_exist(&hash).unwrap());
        assert!(no_temp_files_left(&_scratch.root), "the temp files must be cleaned up");
    }

    /// A tree whose body is not its builder's spelling (here, its entries out of order) is refused
    /// by both stores; the same tree as built is stored by both.
    ///
    /// Revert: skip the body parse in `enforce_header_policy` → the buffered store takes it; skip
    /// it in `store_object_stream` → the streaming store does.
    #[test]
    fn both_stores_refuse_a_tree_body_out_of_order() {
        let _scratch = Scratch::new("tree-out-of-order");

        let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        tree.add_child(TreeItem::new("a".to_string(), "1".repeat(64), DirEntryType::Normal));
        tree.add_child(TreeItem::new("b".to_string(), "2".repeat(64), DirEntryType::Normal));
        let built = LooseObjectBuilder::build_tree(&tree);

        // The latest tree body: its version, then one record per entry. Swap the two records.
        // The header ends at its first null byte: the length VLQ of a non-empty body has none.
        let header_len = built.content.iter().position(|&byte| byte == 0).unwrap() + 1;
        let body = &built.content[header_len..];
        let record = (body.len() - 1) / 2;
        let swapped = [&body[..1], &body[1 + record..], &body[1..1 + record]].concat();
        let respelled = wrap(ObjectType::Tree, &swapped);
        let hash = hash_object_bytes(&respelled);
        assert_eq!(
            parse_tree_bytes(&hash, &respelled).map(|_| ()).err().map(|e| e.contains("canonical")),
            Some(true),
            "the parser refuses it as not canonical"
        );

        let err = store_object_bytes(&hash, &respelled).expect_err("the buffered store refuses it");
        assert!(err.contains("not a well-formed object"), "{}", err);
        let err = store_object_stream(&hash, &mut respelled.as_slice(), respelled.len() as u64)
            .expect_err("the streaming store refuses it");
        assert!(err.contains("not a well-formed object"), "{}", err);
        assert!(!file_utils::does_object_exist(&hash).unwrap());

        // The policy runs before the presence check, so the second store judges the bytes too.
        assert!(
            store_object_stream(
                &built.hash,
                &mut built.content.as_slice(),
                built.content.len() as u64
            )
            .unwrap()
        );
        assert_eq!(store_object_bytes(&built.hash, &built.content), Ok(false));
    }

    /// A chunk exactly at the ceiling whose header arrives a byte at a time is measured from where
    /// its header ends, and stored; one byte more is refused, streamed as it is buffered.
    ///
    /// Revert: measure the payload from the start of the object → the at-ceiling chunk is refused.
    #[test]
    fn store_object_stream_measures_a_chunk_whose_header_arrives_in_pieces() {
        let _scratch = Scratch::new("stream-trickled-chunk");

        // One byte per read until the header is past, so a prefix without its null is peeked.
        struct Trickle<'a> {
            bytes: &'a [u8],
            at: usize,
        }
        impl Read for Trickle<'_> {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                let take = if self.at < 32 { 1 } else { out.len() }
                    .min(self.bytes.len() - self.at)
                    .min(out.len());
                out[..take].copy_from_slice(&self.bytes[self.at..self.at + take]);
                self.at += take;
                Ok(take)
            }
        }

        let at_ceiling = LooseObjectBuilder::build_chunk(&Chunk {
            content: vec![3u8; chunk_utils::MAX_CHUNK_BYTES],
        });
        assert_eq!(
            enforce_header_policy(&at_ceiling.hash, &at_ceiling.content),
            Ok(()),
            "the buffered store takes it"
        );
        store_object_stream(
            &at_ceiling.hash,
            &mut Trickle { bytes: &at_ceiling.content, at: 0 },
            at_ceiling.content.len() as u64,
        )
        .expect("the streaming store takes it too");

        let over = LooseObjectBuilder::build_chunk(&Chunk {
            content: vec![3u8; chunk_utils::MAX_CHUNK_BYTES + 1],
        });
        let err = enforce_header_policy(&over.hash, &over.content)
            .expect_err("the buffered store refuses it");
        assert!(err.contains("chunk ceiling"), "{}", err);
        let err = store_object_stream(
            &over.hash,
            &mut Trickle { bytes: &over.content, at: 0 },
            over.content.len() as u64,
        )
        .expect_err("the streaming store refuses it too");
        assert!(err.contains("chunk ceiling"), "{}", err);
    }

    /// The pack import check refuses an object of an unknown version, and passes the readable one.
    #[test]
    fn validate_imported_object_refuses_an_unknown_version() {
        let blob = LooseObjectBuilder::build_blob(&Blob { content: vec![5u8; 64] });
        let (hash, bytes) = with_version(&blob, 2);

        let err = validate_imported_object(&hash, &bytes)
            .expect_err("an unknown version must be refused");
        assert!(err.contains("loose object version 2"), "{}", err);
        assert!(validate_imported_object(&blob.hash, &blob.content).is_ok());
    }

    /// A stream shorter than its declared length is reported as truncation, and nothing lands.
    #[test]
    fn store_object_stream_reports_truncation() {
        let _scratch = Scratch::new("stream-truncated");

        let content = vec![0x33u8; 500_000];
        let object = LooseObjectBuilder::build_blob(&Blob { content });
        let raw = object.content.clone();

        // Declare far more than the stream actually carries (above the streaming threshold).
        let mut reader = std::io::Cursor::new(raw.clone());
        let declared = (STREAM_STORE_THRESHOLD_BYTES + 1_000_000) as u64;
        let err = store_object_stream(&object.hash, &mut reader, declared)
            .expect_err("a short stream must be truncation");
        assert!(err.contains("truncated"), "{}", err);
        assert!(no_temp_files_left(&_scratch.root), "the temp file must be cleaned up");
    }

    /// `store_object_stream`'s temp file must never collide with `write_file_atomically`'s (the
    /// review's W2 finding): both name a temp file `"{name}.tmp~{pid}-{id}"`-style off their own
    /// independent process-wide counter, so two concurrent writes of the *same* hash — one via
    /// each path — could reach the identical (pid, id) pair by coincidence if the infixes matched.
    /// Firing several of each concurrently at the same hash proves the fix: every writer converges
    /// on the same correct bytes with no corruption, regardless of interleaving.
    #[test]
    fn store_object_stream_never_collides_with_write_file_atomically_on_the_same_hash() {
        let scratch = Scratch::new("stream-vs-atomic-no-collision");

        let content = vec![0x99u8; STREAM_STORE_THRESHOLD_BYTES + 50_000];
        let object = LooseObjectBuilder::build_blob(&Blob { content });
        let raw = object.content.clone();
        let hash = object.hash.clone();
        let root = scratch.root.clone();

        let handles: Vec<_> = (0..8)
            .map(|i| {
                let raw = raw.clone();
                let hash = hash.clone();
                let root = root.clone();

                std::thread::spawn(move || {
                    // `StorageRootScope` is thread-local, so a spawned thread must re-enter it.
                    let _scope = crate::globals::StorageRootScope::enter(&root);

                    if i % 2 == 0 {
                        store_object_bytes(&hash, &raw)
                    } else {
                        let mut reader = std::io::Cursor::new(raw.clone());
                        store_object_stream(&hash, &mut reader, raw.len() as u64)
                    }
                })
            })
            .collect();

        for handle in handles {
            handle.join().expect("no writer thread panics").expect("no writer fails");
        }

        assert_eq!(
            file_utils::retrieve_object_by_hash(&hash).unwrap(),
            raw,
            "the object lands byte-identical regardless of which writer's temp path won the race"
        );
    }

    /// Whether any `.tmp*` file is left under the object store (a failed streamed store must clean
    /// up after itself).
    fn no_temp_files_left(root: &Path) -> bool {
        let objects = root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT).join("objects");
        let Ok(folders) = std::fs::read_dir(&objects) else {
            return true;
        };
        for folder in folders.flatten() {
            if let Ok(files) = std::fs::read_dir(folder.path()) {
                for file in files.flatten() {
                    if file.file_name().to_string_lossy().contains(".tmp") {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Count loose objects under a warehouse root (chunks + recipes + anything else).
    fn loose_object_count(root: &Path) -> usize {
        let objects = root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT).join("objects");
        let mut count = 0;
        let Ok(folders) = std::fs::read_dir(&objects) else {
            return 0;
        };
        for folder in folders.flatten() {
            let name = folder.file_name().to_string_lossy().to_string();
            if name.len() != 2 || !folder.path().is_dir() {
                continue;
            }
            if let Ok(files) = std::fs::read_dir(folder.path()) {
                for file in files.flatten() {
                    if !file.file_name().to_string_lossy().ends_with(".sig") {
                        count += 1;
                    }
                }
            }
        }
        count
    }

    /// A `Read` wrapper that hands out at most one byte per call and counts how many it has
    /// handed out — the deterministic proof a decode stopped pulling input before the compressed
    /// frame ended, without any fault hook.
    ///
    /// One byte at a time defeats `BufReader`'s normal behaviour of filling its whole internal
    /// buffer (tens of KiB) from a single underlying read whenever that much is available: a
    /// bomb frame's *compressed* representation is tiny (a genuine bomb is small on disk), so a
    /// single eager fill would slurp the entire frame before decode output ever reaches the
    /// ceiling, making "bytes consumed" trivially equal "frame length" regardless of whether the
    /// decode is bounded. Throttling to one byte per call keeps input consumption in lockstep
    /// with decode progress, so under-consumption reflects the decoder's real behaviour.
    struct OneByteAtATime<'a> {
        remaining: &'a [u8],
        consumed: usize,
    }

    impl<'a> Read for OneByteAtATime<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.remaining.is_empty() || buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.remaining[0];
            self.remaining = &self.remaining[1..];
            self.consumed += 1;
            Ok(1)
        }
    }

    /// A zstd frame that decodes to exactly `len` zero bytes. Zeros RLE-compress to a few dozen
    /// bytes regardless of `len`, so a fixture many times the ceiling stays cheap to build.
    fn zstd_frame_of_zeros(len: u64) -> Vec<u8> {
        zstd::stream::encode_all(std::io::repeat(0u8).take(len), 0)
            .expect("encoding a repeat-byte source never fails")
    }

    #[test]
    fn decode_object_bounded_stops_reading_a_bomb_before_the_frame_ends() {
        // INV-1 (streaming cap, the central spike): a small frame that *would* decode to 4x the
        // ceiling must be refused without the decoder ever consuming the whole compressed frame —
        // that under-consumption is the deterministic proof the decode is bounded, not just its
        // output.
        let frame = zstd_frame_of_zeros(4 * MAX_OBJECT_BYTES as u64);
        let mut throttled = OneByteAtATime { remaining: &frame, consumed: 0 };

        let result = decode_object_bounded(&mut throttled);

        assert!(
            matches!(result, Err(BoundedDecodeError::OverCeiling)),
            "a bomb frame must be refused as over-ceiling"
        );
        assert!(
            throttled.consumed < frame.len(),
            "the decoder must stop pulling input before the frame is fully consumed \
            (consumed {} of {} bytes)",
            throttled.consumed,
            frame.len()
        );
    }

    #[test]
    fn decode_object_bounded_accepts_exactly_the_ceiling() {
        // INV-2: the ceiling itself is legal — this is not an off-by-one refusal.
        let frame = zstd_frame_of_zeros(MAX_OBJECT_BYTES as u64);

        let bytes = decode_object_bounded(frame.as_slice()).expect("exactly-at-ceiling is Ok");

        assert_eq!(bytes.len(), MAX_OBJECT_BYTES);
    }

    #[test]
    fn decode_object_bounded_refuses_one_byte_over_the_ceiling() {
        // INV-3 (the `+1` clause): one byte over must be refused outright, never silently
        // truncated down to a plausible-looking Ok at the ceiling.
        let frame = zstd_frame_of_zeros(MAX_OBJECT_BYTES as u64 + 1);

        let result = decode_object_bounded(frame.as_slice());

        assert!(
            matches!(result, Err(BoundedDecodeError::OverCeiling)),
            "a frame one byte over the ceiling must be refused, not truncated to Ok"
        );
    }

    /// A zstd frame of `content` whose header declares a `window_log` window (a stream encoder
    /// with no pledged size writes the window it was configured with, whatever the content).
    fn frame_with_window(content: &[u8], window_log: u32, dictionary: Option<&[u8]>) -> Vec<u8> {
        let mut out = Vec::new();
        let mut encoder = match dictionary {
            Some(dictionary) => {
                zstd::stream::Encoder::with_dictionary(&mut out, 3, dictionary).unwrap()
            }
            None => zstd::stream::Encoder::new(&mut out, 3).unwrap(),
        };
        encoder.window_log(window_log).unwrap();
        std::io::Write::write_all(&mut encoder, content).unwrap();
        encoder.finish().unwrap();
        out
    }

    #[test]
    fn an_object_frame_declaring_a_window_past_the_bound_is_refused_and_one_at_it_decodes() {
        let content = b"a small object whose frame claims a large window".repeat(10);

        let over = frame_with_window(&content, MAX_DECODE_WINDOW_LOG + 1, None);
        assert!(matches!(decode_object_bounded(&over[..]), Err(BoundedDecodeError::Malformed(_))));

        let at = frame_with_window(&content, MAX_DECODE_WINDOW_LOG, None);
        assert_eq!(decode_object_bounded(&at[..]).unwrap(), content);
    }

    #[test]
    fn a_delta_frame_declaring_a_window_past_the_bound_is_refused_and_one_at_it_decodes() {
        let base = b"the base object a delta is made against ".repeat(50);
        let mut target = base.clone();
        target.extend(b" and an edit");

        let over = frame_with_window(&target, MAX_DECODE_WINDOW_LOG + 1, Some(&base));
        assert!(crate::util::delta_utils::decompress_delta(&base, &over, target.len()).is_err());

        let at = frame_with_window(&target, MAX_DECODE_WINDOW_LOG, Some(&base));
        assert_eq!(
            crate::util::delta_utils::decompress_delta(&base, &at, target.len()).unwrap(),
            target
        );
    }

    /// Mixed content — runs of repeats far apart, interleaved with incompressible noise — large
    /// enough that a writer choosing its window from the content would choose one past the
    /// bound. Every writer this build has must still produce frames the bounded decoders read.
    fn large_mixed_content(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        let mut noise = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        };
        let motif: Vec<u8> = (0..4096).map(|_| noise()).collect();
        let mut content = Vec::with_capacity(len);

        while content.len() < len {
            content.extend(&motif);
            content.extend((0..8192).map(|_| noise()));
        }

        content.truncate(len);
        content
    }

    #[test]
    fn every_writer_produces_frames_the_bounded_decoders_read() {
        // The loose-object and bundle writers share one encoder configuration (level 0, no
        // pledged size); the delta writer is the bulk compressor against a dictionary.
        let object = large_mixed_content(MAX_OBJECT_BYTES, 1);
        let compressed = zstd::encode_all(&object[..], 0).unwrap();
        assert_eq!(decode_object_bounded(&compressed[..]).unwrap(), object);

        let base = large_mixed_content(crate::util::delta_utils::MAX_DELTA_TARGET_BYTES, 2);
        let mut target = base.clone();
        target[1000..2000].copy_from_slice(&[9u8; 1000]);
        target.extend(b"appended");
        target.truncate(crate::util::delta_utils::MAX_DELTA_TARGET_BYTES);
        let delta = crate::util::delta_utils::compress_delta(&base, &target).unwrap();
        assert_eq!(
            crate::util::delta_utils::decompress_delta(&base, &delta, target.len()).unwrap(),
            target
        );
    }
}
