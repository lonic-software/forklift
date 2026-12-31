use crate::model::tree_item::{Children, TreeEntry, TreeItem};
use crate::util::{byte_utils, object_utils};

/// Build a tree object with version `V2026_07_02`.
///
/// This version length-prefixes entry names instead of terminating them with an EOT byte:
/// file names may legally contain almost any byte, EOT and new line included (the parser
/// refuses a name that is not one path component, see `tree_parser::check_entry_name`), so a
/// terminator byte cannot delimit them safely.
///
/// # Arguments
/// * `version` - The version of the object.
/// * `tree`    - The tree item data.
///
/// # Returns
/// The bytes of the tree object.
pub fn build(version: u64, tree: &TreeItem) -> Vec<u8> {
    let mut content: Vec<u8> = Vec::new();

    content.extend(byte_utils::number_to_vlq_bytes(version));

    add_items(&mut content, tree.get_subtrees());
    add_items(&mut content, tree.get_files());

    content
}

/// Add the given tree items to the content.
///
/// # Arguments
/// * `content` - The content to add the items to.
/// * `items`   - The items to add.
fn add_items(content: &mut Vec<u8>, items: Children<'_>) {
    for (_, item) in items {
        write_entry(content, &TreeEntry::of(item));
    }
}

/// Add a single entry to the content. The parser compares what this writes for an entry with the
/// bytes it read the entry from, so it is the one definition of an entry's canonical bytes.
///
/// # Arguments
/// * `content` - The content to add the entry to.
/// * `entry`   - The entry to add.
pub fn write_entry(content: &mut Vec<u8>, entry: &TreeEntry<'_>) {
    content.extend(byte_utils::number_to_vlq_bytes(entry.item_type.get_code()));
    content.extend(byte_utils::number_to_vlq_bytes(entry.name.len() as u64));
    content.extend(entry.name.as_bytes());
    content.extend(entry.hash.as_bytes());
    object_utils::push_new_line(content);
}
