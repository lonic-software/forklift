use crate::enums::dir_entry_type::DirEntryType;
use crate::globals;
use crate::model::tree_item::TreeEntry;
use crate::util::byte_utils;

/// Read a single entry of a tree object with version `V2026_07_02`, without copying it.
/// The name is length-prefixed (see the builder for the reasoning).
///
/// # Arguments
/// * `offset`  - The offset to start parsing at. This should be the byte *after* the last entry
/// (or after the version code if it's the first entry).
/// * `content` - The bytes of the tree object.
///
/// # Returns
/// * `Ok((TreeEntry, usize))`:
///    * `TreeEntry` - The entry, as it is stored. It is not validated here:
///                    [`tree_parser::check_tree`] does that for every version.
///    * `usize`     - The number of bytes read, at least one.
/// * `Err(String)` - The error message.
///
/// [`tree_parser::check_tree`]: crate::parser::object::tree::tree_parser::check_tree
pub fn read_entry(offset: usize, content: &[u8]) -> Result<(TreeEntry<'_>, usize), String> {
    let mut cursor = 0;

    let type_code = byte_utils::number_from_vlq_bytes(offset, content)
        .map(|(value, bytes_read)| {
            cursor += bytes_read;
            value
        })?;

    let item_type = DirEntryType::from_code(type_code)?;

    let name_length = byte_utils::number_from_vlq_bytes(offset + cursor, content)
        .map(|(value, bytes_read)| {
            cursor += bytes_read;
            value
        })? as usize;

    let name_start = offset + cursor;
    // `name_length` is an attacker-controlled length prefix, so fold the overflow guard into the
    // bounds check: a huge value is reported as truncated rather than panicking on the addition
    // (an `attempt to add with overflow` in debug, a wrapped out-of-range slice in release).
    let name_end = name_start.checked_add(name_length)
        .filter(|end| *end <= content.len())
        .ok_or_else(|| "Tree entry name is truncated.".to_string())?;

    let name = std::str::from_utf8(&content[name_start..name_end])
        .map_err(|_| "Failed to parse the name of the tree item.".to_string())?;
    cursor += name_length;

    let hash = byte_utils::slice_until_byte_value(
        offset + cursor,
        content,
        globals::BYTE_NEW_LINE
    ).ok_or(
        "Expected hash of tree item, but not found.".to_string()
    ).and_then(|(value, bytes_read)| {
        cursor += bytes_read;
        std::str::from_utf8(value)
            .map_err(|_| "Failed to parse the hash of the tree item.".to_string())
    })?;

    Ok((TreeEntry { name, hash, item_type }, cursor))
}
