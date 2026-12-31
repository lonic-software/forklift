use crate::model::tree_item::{TreeEntry, TreeItem};

const CODE_VERSION_2024_09_04: u64 = 1;
const CODE_VERSION_2026_07_02: u64 = 2;

/// Versions of the tree object format.
pub enum TreeVersion {
    /// The original version, defined on 09/04/2024.
    V2024_09_04,

    /// Entry names are length-prefixed instead of EOT-terminated, so that names containing
    /// EOT or new line bytes cannot corrupt the object. Defined on 07/02/2026.
    V2026_07_02,
}

impl TreeVersion {
    /// Get the code of the version.
    ///
    /// # Returns
    /// * `u64` - The code of the version.
    pub fn code(&self) -> u64 {
        match self {
            TreeVersion::V2024_09_04 => CODE_VERSION_2024_09_04,
            TreeVersion::V2026_07_02 => CODE_VERSION_2026_07_02,
        }
    }

    /// Get the version for the given code.
    ///
    /// # Arguments
    /// * `code` - The code of the version.
    ///
    /// # Returns
    /// * `Ok(TreeVersion)` - The version associated with the given code.
    /// * `Err(String)`     - The error message if the version is unknown.
    pub fn from_code(code: u64) -> Result<Self, String> {
        match code {
            CODE_VERSION_2024_09_04 => Ok(TreeVersion::V2024_09_04),
            CODE_VERSION_2026_07_02 => Ok(TreeVersion::V2026_07_02),
            _ => Err(format!("Unknown tree version: {}", code)),
        }
    }

    /// Get the object builder function for the version.
    ///
    /// # Returns
    /// * `impl Fn(&TreeItem) -> Vec<u8>` - The object builder function.
    pub fn get_builder(&self) -> impl Fn(&TreeItem) -> Vec<u8> + '_ {
        let builder_fn = match self {
            TreeVersion::V2024_09_04 => crate::builder::object::tree::version::v2024_09_04::build,
            TreeVersion::V2026_07_02 => crate::builder::object::tree::version::v2026_07_02::build,
        };

        move |t: &TreeItem| builder_fn(self.code(), t)
    }

    /// Read the entry at `offset`, borrowing it from `content`. It is returned as stored; callers
    /// go through `tree_parser`, which validates it.
    ///
    /// # Arguments
    /// * `offset`  - Where the entry starts.
    /// * `content` - The bytes of the tree object.
    ///
    /// # Returns
    /// * `Ok((TreeEntry, usize))` - The entry and the number of bytes read, at least one.
    /// * `Err(String)`            - The error message.
    pub fn read_entry<'a>(
        &self,
        offset: usize,
        content: &'a [u8],
    ) -> Result<(TreeEntry<'a>, usize), String> {
        match self {
            TreeVersion::V2024_09_04 => {
                crate::parser::object::tree::version::v2024_09_04::read_entry(offset, content)
            }
            TreeVersion::V2026_07_02 => {
                crate::parser::object::tree::version::v2026_07_02::read_entry(offset, content)
            }
        }
    }

    /// Append the bytes the version writes for `entry`.
    ///
    /// # Arguments
    /// * `content` - The content to add the entry to.
    /// * `entry`   - The entry to write.
    pub fn write_entry(&self, content: &mut Vec<u8>, entry: &TreeEntry<'_>) {
        match self {
            TreeVersion::V2024_09_04 => {
                crate::builder::object::tree::version::v2024_09_04::write_entry(content, entry)
            }
            TreeVersion::V2026_07_02 => {
                crate::builder::object::tree::version::v2026_07_02::write_entry(content, entry)
            }
        }
    }

    /// Get the latest version of the tree object format.
    ///
    /// # Returns
    /// The latest version of the tree object format.
    pub fn latest() -> Self {
        TreeVersion::V2026_07_02
    }
}
