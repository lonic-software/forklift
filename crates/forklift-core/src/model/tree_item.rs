use std::borrow::Borrow;
use std::cmp::Ordering;
use std::collections::btree_set;
use std::collections::BTreeSet;
use crate::enums::dir_entry_type::DirEntryType;

/// Represents a tree item (i.e., a directory or file).
///
/// `Clone` is cheap: only one level is ever loaded (see [`object_utils::load_tree`]), so a
/// subtree child has no children of its own — cloning a `TreeItem` copies its immediate entries,
/// never a whole subtree recursively.
///
/// A directory can hold hundreds of thousands of entries, and each is a `TreeItem`, so the type is
/// kept small: an entry without children pays one pointer for them, and a child's name is held
/// once, as its own `name`, rather than again as a map key.
/// `store_object_stream`'s memory test measures it.
///
/// [`object_utils::load_tree`]: crate::util::object_utils::load_tree
#[derive(Clone)]
pub struct TreeItem {
    pub name: String,
    pub hash: String,
    pub item_type: DirEntryType,
    children: Option<Box<ChildSets>>
}

/// The children of a [`TreeItem`], subtrees apart from files, as the tree format stores them.
#[derive(Clone, Default)]
struct ChildSets {
    trees: BTreeSet<ByName>,
    files: BTreeSet<ByName>
}

/// A child, ordered and found by its name alone.
#[derive(Clone)]
struct ByName(TreeItem);

impl Borrow<str> for ByName {
    fn borrow(&self) -> &str {
        &self.0.name
    }
}

impl PartialEq for ByName {
    fn eq(&self, other: &Self) -> bool {
        self.0.name == other.0.name
    }
}

impl Eq for ByName {}

impl PartialOrd for ByName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ByName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.name.cmp(&other.0.name)
    }
}

/// The subtrees or the files of a [`TreeItem`], each with its name, sorted by name (ascending).
#[derive(Clone, Default)]
pub struct Children<'a>(btree_set::Iter<'a, ByName>);

impl<'a> Iterator for Children<'a> {
    type Item = (&'a String, &'a TreeItem);

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|ByName(item)| (&item.name, item))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl ExactSizeIterator for Children<'_> {}

/// One entry of a stored tree object, borrowed from the object's bytes: what a [`TreeItem`] child
/// is, before anything is allocated for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeEntry<'a> {
    pub name: &'a str,
    pub hash: &'a str,
    pub item_type: DirEntryType,
}

impl<'a> TreeEntry<'a> {
    /// The entry a tree object stores for `item`.
    pub fn of(item: &'a TreeItem) -> TreeEntry<'a> {
        TreeEntry { name: &item.name, hash: &item.hash, item_type: item.item_type }
    }

    /// The entry as a childless [`TreeItem`] that owns its name and hash.
    pub fn to_item(&self) -> TreeItem {
        TreeItem::new(self.name.to_string(), self.hash.to_string(), self.item_type)
    }
}

impl TreeItem {
    /// Create a new tree item.
    ///
    /// # Arguments
    /// * `name`      - The name of the item.
    /// * `hash`      - The hash of the item.
    /// * `item_type` - The type of the item.
    ///
    /// # Returns
    /// The tree item.
    pub fn new(name: String, hash: String, item_type: DirEntryType) -> TreeItem {
        TreeItem {
            name,
            hash,
            item_type,
            children: None,
        }
    }

    /// Check if the item is a tree (i.e., a directory).
    ///
    /// # Returns
    /// `true` if the item is a tree, `false` otherwise.
    pub fn is_tree(&self) -> bool {
        self.item_type == DirEntryType::Tree
    }

    /// Add a child to the tree item. It replaces a child of the same kind (subtree or file) and
    /// name.
    ///
    /// # Arguments
    /// * `child` - The child to add.
    pub fn add_child(&mut self, child: TreeItem) {
        let children = self.children.get_or_insert_default();
        let same_kind = if child.is_tree() { &mut children.trees } else { &mut children.files };

        same_kind.replace(ByName(child));
    }

    /// Get the subtrees of the tree item, sorted by name (ascending).
    ///
    /// # Returns
    /// The subtrees.
    pub fn get_subtrees(&self) -> Children<'_> {
        self.children.as_ref().map(|children| Children(children.trees.iter())).unwrap_or_default()
    }

    /// Get the files of the tree item, sorted by name (ascending).
    ///
    /// # Returns
    /// The files.
    pub fn get_files(&self) -> Children<'_> {
        self.children.as_ref().map(|children| Children(children.files.iter())).unwrap_or_default()
    }

    /// Get the subtree named `name`, if this tree has one.
    pub fn get_subtree(&self, name: &str) -> Option<&TreeItem> {
        self.children.as_ref()?.trees.get(name).map(|ByName(item)| item)
    }

    /// Get the file named `name`, if this tree has one.
    pub fn get_file(&self, name: &str) -> Option<&TreeItem> {
        self.children.as_ref()?.files.get(name).map(|ByName(item)| item)
    }
}
