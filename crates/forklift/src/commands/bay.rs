use crate::cli::BayAction;
use crate::output::{self, CommandOutput};
use forklift_core::globals;
use forklift_core::util::operation_utils::{Operation, OperationKind};
use forklift_core::util::path_utils::WarehousePath;
use forklift_core::util::progress_utils::Progress;
use forklift_core::util::scope_utils::{PathScope, ScopeClass};
use forklift_core::util::taint_utils::Checkout;
use forklift_core::util::{
    bay_utils, file_utils, lock_utils, object_utils, operation_utils, pallet_utils, scope_utils,
    shift_utils, warehouse_utils,
};
use serde::Serialize;
use std::path::PathBuf;

/// Handle the bay command (§7.5): parallel working directories bound to one warehouse.
///
/// # Arguments
/// * `action` - The subcommand (`None` lists the bays).
///
/// # Returns
/// * `Ok(())`      - If the command was handled.
/// * `Err(String)` - If a bay could not be created, listed or removed.
pub fn handle_command(action: Option<BayAction>) -> Result<(), String> {
    match action {
        Some(BayAction::Add { name, path, scope }) => add(&name, path, scope),
        Some(BayAction::Remove { name }) => remove(&name),
        None => list(),
    }
}

/// Create a bay: a new pallet `<name>` at the current head, and a working directory bound
/// to this warehouse — sharing its object store and refs, with its own working tree,
/// inventory, current pallet and lock.
///
/// When `scope_paths` are given, the bay is **scoped (sparse, §7.6)**: it materializes and
/// operates on only those subtrees. On a full warehouse the object store still holds everything
/// (only materialization is scoped); on a sparse one the bay scope must stay within the
/// warehouse fetch scope. The scope is recorded bay-locally and drives the materialize, and
/// every later stack copies the out-of-scope siblings forward by hash.
fn add(name: &str, path: Option<String>, scope_paths: Vec<String>) -> Result<(), String> {
    bay_utils::validate_bay_name(name)?;

    // A bay is its own line of work: it checks out a new pallet named after it.
    if pallet_utils::does_pallet_exist(name)? {
        return Err(format!(
            "A pallet named \"{}\" already exists; a bay checks out a new pallet, so pick \
            another name.",
            name
        ));
    }
    if bay_utils::does_bay_exist(name) {
        return Err(format!("A bay named \"{}\" already exists.", name));
    }

    // The working tree the CLI entered (the current directory) is the warehouse's, or a bay's when
    // run inside one; the new bay belongs to the warehouse either way, never to the bay.
    let working_root = std::env::current_dir()
        .map_err(|e| format!("Error while getting the working tree root: {}", e))?;
    let warehouse_root = match globals::forklift_root().parent() {
        Some(shared) if globals::active_bay().is_some() => shared.to_path_buf(),
        _ => working_root.clone(),
    };

    // A bay branches off the parcel this bay's files stand on (the current pallet's head, unless
    // another bay moved it since), so there must be one.
    let position = pallet_utils::read_position()?;
    let current = position.pallet.clone();
    let head = position.base.clone().ok_or(format!(
        "Pallet \"{}\" has nothing stacked yet; stack something before opening a bay.",
        current
    ))?;

    let tree = object_utils::load_parcel(&head)?.tree_hash;

    // Normalize and validate the scope prefixes (against the head tree) before anything is
    // created, so a typo'd or non-directory scope refuses up front rather than yielding a
    // silently empty bay. Resolved while still at the warehouse root, before the cwd changes.
    let scope = resolve_scope(&scope_paths, &tree)?;

    let bay_dir = resolve_bay_dir(name, path, &working_root, &warehouse_root)?;

    if bay_dir.exists() && bay_dir.read_dir().map(|mut d| d.next().is_some()).unwrap_or(false) {
        return Err(format!(
            "\"{}\" already exists and is not empty; choose an empty (or new) directory for the bay.",
            bay_dir.to_string_lossy()
        ));
    }

    // The bay's records store both paths as text; refuse one that is not before anything is
    // created, so a refusal leaves no half-made bay behind.
    bay_utils::check_bay_paths_recordable(&warehouse_root, &bay_dir)?;

    // In a cache warehouse, the bay's content is fetched before anything is created, so an origin
    // that cannot be reached refuses the bay with nothing made.
    shift_utils::ensure_tree_present(&tree, &scope)?;

    // The bay's pallet, at the current head (a shared ref).
    pallet_utils::update_pallet_head(name, None, &head, &pallet_utils::RefPreconditions::NONE)?;

    // The bay's working directory + its local state folder + the redirect back here.
    std::fs::create_dir_all(&bay_dir).map_err(|e| {
        format!("Error while creating the bay directory \"{}\": {}", bay_dir.to_string_lossy(), e)
    })?;
    file_utils::create_folder_if_not_exists(&bay_utils::bay_state_dir(name))?;
    // The checkout scope goes in before the marker, so recovery fills in only the scope:
    // the materialize (and every later scope-aware verb in this bay, `forklift heal` included)
    // reads it back through `scope_utils::current_scope`. It is written for an unscoped bay too,
    // since a bay with no scope file is refused rather than read as unscoped.
    scope_utils::set_bay_scope_for(&Checkout::Bay(name.to_string()), &scope)?;
    // Raised in the new bay before its position, and finished once its tree is materialized: a
    // bay interrupted between the two is filled in by `forklift heal` (or dropped by `bay remove`).
    let position = pallet_utils::BayPosition::new(name, Some(head.clone()));
    let mut operation =
        Operation::new(OperationKind::BayCreation, position.clone(), Some(tree.clone()), position);
    operation.target_tree = Some(tree.clone());
    operation_utils::raise_in(&bay_utils::bay_state_dir(name), &operation)?;
    // The position goes in first, so a listed bay always has one for collection to root; a bay
    // interrupted before it is named by collection's refusal until `bay remove` drops it.
    pallet_utils::write_position_for(
        &Checkout::Bay(name.to_string()),
        &pallet_utils::BayPosition::new(name, Some(head.clone())),
    )?;
    // The path file is written before the redirect, so a bay without a path file never wrote
    // one — which is what lets `bay remove` drop such a bay without leaving a redirect behind.
    bay_utils::write_bay_path(name, &bay_dir)?;
    bay_utils::write_bay_redirect(&bay_dir, &warehouse_root, name)?;

    // Enter the bay to check out its pallet and materialize its working tree. The current
    // warehouse lock holds its sidecar open, so switching context here does not affect its
    // release.
    globals::set_bay_context(
        warehouse_root.join(globals::FOLDER_NAME_FORKLIFT_ROOT),
        bay_dir.join(globals::FOLDER_NAME_FORKLIFT_ROOT),
        name.to_string(),
    );
    std::env::set_current_dir(&bay_dir).map_err(|e| {
        format!("Error while entering the bay \"{}\": {}", bay_dir.to_string_lossy(), e)
    })?;

    // The new bay's own lock, held until it is filled: a command run in the bay meanwhile is
    // refused rather than staging against a half-made tree or clearing an assembly in flight.
    let _bay_lock = lock_utils::WarehouseLock::acquire()?;

    shift_utils::materialize_tree(
        None,
        &tree,
        "Creating the bay",
        file_utils::take_stat_anchor()?,
        &Progress::NONE,
        &[],
    )?;
    operation_utils::finish()?;

    output::emit(&BayCreated {
        name: name.to_string(),
        path: bay_dir.to_string_lossy().into_owned(),
        pallet: name.to_string(),
        head,
        scope: scope.prefixes().to_vec(),
    });

    Ok(())
}

/// Normalize the `--scope` prefixes into a [`PathScope`] and verify each names a
/// directory (subtree) in the head tree. An empty list yields the full (unscoped) scope, which a
/// sparse warehouse refuses here, before any bay state exists.
///
/// On a sparse warehouse, every requested prefix is checked against the warehouse fetch scope
/// **before** it is ever used to load a tree object: a prefix outside the fetch scope may name
/// an object that was never downloaded (a spine ancestor like `src` when only `src/api` was
/// fetched, or a sealed sibling like `src/web` itself), and `is_directory_in_tree` below would
/// otherwise hard-error on that absent object instead of refusing cleanly. Checking here, before
/// `add` creates any bay state, also keeps a rejected `--scope` from leaving a half-created bay
/// behind — `scope_utils::set_bay_scope` re-checks the same ⊆ invariant later, but only after
/// the pallet ref, directory and redirect already exist.
fn resolve_scope(scope_paths: &[String], head_tree_hash: &str) -> Result<PathScope, String> {
    let fetch_scope = scope_utils::read_fetch_scope()?;

    if scope_paths.is_empty() {
        if !fetch_scope.is_full() {
            return Err(format!(
                "This warehouse is sparse, so a bay cannot check out every path. Add it with \
                --scope, naming paths within the fetch scope ({}).",
                fetch_scope.prefixes().join(", ")
            ));
        }
        return Ok(PathScope::full());
    }
    let mut keys: Vec<String> = Vec::new();

    for raw in scope_paths {
        let path = WarehousePath::from_user_input(raw)?;

        if path.is_root() {
            return Err(if fetch_scope.is_full() {
                "A scope of the warehouse root is the whole tree — open a plain bay (without \
                --scope) instead."
                    .to_string()
            } else {
                format!(
                    "A scope of the warehouse root is the whole tree, which a bay of this sparse \
                    warehouse cannot check out. Name paths within the fetch scope ({}) instead.",
                    fetch_scope.prefixes().join(", ")
                )
            });
        }

        let key = path.as_key().to_string();

        if !fetch_scope.is_full() && fetch_scope.classify(&key) != ScopeClass::InScope {
            return Err(format!(
                "\"{}\" is outside the warehouse's fetch scope ({}), so it cannot be a bay \
                scope. Fetch it first with \"forklift scope fetch {}\".",
                raw,
                fetch_scope.prefixes().join(", "),
                raw
            ));
        }

        if !is_directory_in_tree(head_tree_hash, &key)? {
            return Err(format!(
                "\"{}\" is not a directory in the current head, so it cannot be a bay scope.",
                raw
            ));
        }

        keys.push(key);
    }

    Ok(PathScope::from_prefixes(keys))
}

/// Whether a warehouse path resolves to a subtree (directory) in the given root tree.
fn is_directory_in_tree(root_tree_hash: &str, key: &str) -> Result<bool, String> {
    let mut current = object_utils::load_tree(root_tree_hash)?;

    for component in key.split('/') {
        let subtree = current
            .get_subtrees()
            .find(|(name, _)| name.as_str() == component)
            .map(|(_, item)| item.hash.clone());

        match subtree {
            Some(hash) => current = object_utils::load_tree(&hash)?,
            None => return Ok(false),
        }
    }

    Ok(true)
}

/// Resolve where the bay's working directory should live: the given path (relative to the
/// directory the user invoked forklift from, below `working_root`), or a default sibling of the
/// warehouse.
fn resolve_bay_dir(
    name: &str,
    path: Option<String>,
    working_root: &std::path::Path,
    warehouse_root: &std::path::Path,
) -> Result<PathBuf, String> {
    match path {
        Some(path) => {
            let given = PathBuf::from(path);

            if given.is_absolute() {
                Ok(given)
            } else {
                // The CLI changed into the root of the working tree it was run in (the bay's,
                // inside a bay); resolve relative to where the user actually was.
                Ok(working_root.join(warehouse_utils::cwd_relative_to_root()).join(given))
            }
        }
        None => {
            let dir_name = warehouse_root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "warehouse".to_string());
            let parent = warehouse_root.parent().unwrap_or(warehouse_root);

            Ok(parent.join(format!("{}.{}", dir_name, name)))
        }
    }
}

/// List the bays: their names, working directories and current pallets.
fn list() -> Result<(), String> {
    let bays = bay_utils::list_bays()?
        .into_iter()
        .map(|name| {
            // A folder whose name is not a valid bay name is refused, never listed as a bay.
            // `bay remove` addresses it by its exact folder name, which is the way out.
            bay_utils::validate_bay_name(&name).map_err(|e| invalid_bay_folder(&name, &e))?;

            // A bay whose creation failed before recording its directory lists with none.
            let path = bay_utils::read_bay_path(&name)?
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let pallet = bay_utils::read_bay_current_pallet(&name).map_err(|e| {
                forklift_core::error::prefix_message(
                    &format!("Bay \"{}\" could not be listed", name),
                    e,
                )
            })?;

            Ok(BayEntry { name, path, pallet })
        })
        .collect::<Result<_, String>>()?;

    output::emit(&BayList { bays });

    Ok(())
}

/// The refusal for a bays-folder entry whose name the grammar refuses. The listing just read the
/// entry, and `bay remove` resolves the exact folder name, so its command line is the way out
/// wherever one can spell the name (see [`bay_utils::remove_command`]).
fn invalid_bay_folder(name: &str, error: &str) -> String {
    let folder = std::path::absolute(bay_utils::bay_state_dir(name))
        .unwrap_or_else(|_| bay_utils::bay_state_dir(name));

    match bay_utils::remove_command(name) {
        Some(command) => format!(
            "The bay folder \"{}\" does not hold a valid bay: {}. Remove it with \"{}\".",
            folder.to_string_lossy(),
            error,
            command
        ),
        // No command line reaches it: the deletions `bay remove` would make, by hand.
        None => format!(
            "The bay folder \"{}\" does not hold a valid bay: {}. To remove the bay by hand, {}.",
            folder.to_string_lossy(),
            error,
            bay_utils::manual_removal_steps(name, &bay_utils::read_bay_path(name))
        ),
    }
}

/// Remove a bay: de-register it (its local state and the redirect in its working tree).
/// The bay's pallet is a normal ref and is kept; the materialized files are left in place.
///
/// The name is matched byte for byte against the bay folders (see
/// [`bay_utils::is_listed_bay`]), not against the name grammar: a bay whose name the grammar now
/// refuses can still be removed, and `.`, `..` or a path never resolve to another folder.
fn remove(name: &str) -> Result<(), String> {
    if !bay_utils::is_listed_bay(name)? {
        return Err(format!("There is no bay named \"{}\".", name));
    }

    // A bay that never recorded its working directory (its creation failed first) has no
    // redirect to drop: `bay add` writes the path file before the redirect. One whose record
    // cannot be read refuses: removing the state alone would leave that directory redirecting
    // to a bay that no longer exists.
    let bay_dir = bay_utils::read_bay_path(name).map_err(|e| {
        format!(
            "{} To remove the bay by hand, {}.",
            e,
            bay_utils::manual_removal_steps(name, &Err(e.clone()))
        )
    })?;

    // Drop the bay's `.forklift` folder so the directory is no longer a bay (a working tree that
    // is already gone is fine). While it still redirects, the state is kept: dropping it would
    // leave the directory naming a bay that no longer exists.
    let left = match bay_dir
        .as_ref()
        .map(|bay_dir| bay_utils::remove_bay_redirect(bay_dir, &globals::forklift_root(), name))
    {
        None | Some(Ok(())) => None,
        Some(Err(bay_utils::RedirectRemoval::Kept(e))) => {
            let entry = bay_dir.unwrap_or_default().join(globals::FOLDER_NAME_FORKLIFT_ROOT);
            // Named by what it is, so the deletion the remedy asks for is the one that works.
            let kind = match std::fs::symlink_metadata(&entry) {
                Ok(metadata) if metadata.file_type().is_symlink() => "link",
                Ok(metadata) if metadata.is_dir() => "folder",
                _ => "file",
            };
            return Err(format!(
                "{} The bay \"{}\" was kept, since its working directory may still redirect to it. To \
                remove it anyway, delete the {} \"{}\" by hand, then run this command again.",
                e,
                name,
                kind,
                entry.to_string_lossy()
            ));
        }
        Some(Err(bay_utils::RedirectRemoval::Left(e))) => Some(e),
    };

    bay_utils::remove_bay_state(name)?;

    if let Some(e) = left {
        return Err(format!("The bay \"{}\" was removed. {}", name, e));
    }

    output::emit(&BayRemoved { name: name.to_string() });

    Ok(())
}

/// A newly created bay.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct BayCreated {
    name: String,
    path: String,
    pallet: String,
    head: String,

    /// The bay's checkout scope prefixes (empty for a full, unscoped bay).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scope: Vec<String>,
}

impl CommandOutput for BayCreated {
    fn render_human(&self) {
        println!(
            "Opened bay \"{}\" at \"{}\" on pallet \"{}\" (head {}).",
            self.name, self.path, self.pallet, self.head
        );

        if self.scope.is_empty() {
            println!("cd into it to work there — it shares this warehouse's objects and refs.");
        } else {
            println!(
                "Scoped (sparse) to: {}. cd into it to work there — it materializes only those \
                subtrees and shares this warehouse's objects and refs.",
                self.scope.join(", ")
            );
        }
    }
}

/// The list of bays.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct BayList {
    bays: Vec<BayEntry>,
}

/// One bay in the list.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct BayEntry {
    name: String,
    path: String,

    /// The bay's current pallet (`null` when unreadable).
    #[serde(skip_serializing_if = "Option::is_none")]
    pallet: Option<String>,
}

impl CommandOutput for BayList {
    fn render_human(&self) {
        if self.bays.is_empty() {
            println!("No bays. Open one with \"forklift bay add <name>\".");
            return;
        }

        for bay in &self.bays {
            let pallet = bay.pallet.as_deref().unwrap_or("(unborn)");
            println!("{}  on \"{}\"  at {}", bay.name, pallet, bay.path);
        }
    }
}

/// A removed bay.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct BayRemoved {
    name: String,
}

impl CommandOutput for BayRemoved {
    fn render_human(&self) {
        println!(
            "Removed bay \"{}\" (its pallet is kept; delete the directory to reclaim the space).",
            self.name
        );
    }
}

/// The `--json` `data` schema(s) this command can emit (see `docs/generated/json-schemas.md`).
#[cfg(feature = "docgen")]
pub(crate) fn __docgen_schemas() -> Vec<crate::docgen::OutputSchema> {
    vec![
        crate::docgen::OutputSchema::of::<BayCreated>(),
        crate::docgen::OutputSchema::of::<BayList>(),
        crate::docgen::OutputSchema::of::<BayRemoved>(),
    ]
}
