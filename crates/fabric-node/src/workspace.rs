//! Workspace bundle packing/hydration (with traversal validation) and local host capability
//! probing for `PeerMeta` advertisements and `FabricScheduler` placement.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use fabric_schema::arm64_state::CoreVmmHostProfile;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::RuntimeId;
use fabric_traits::{FabricError, FabricResult};
use fabric_vmm::core_vmm::CoreVmmDriver;
use fabric_vmm::guest_owner::{GuestOwner, OwnerStore, with_owner_access};
use fabric_vmm::workspace_changes::{WorkspaceChange, WorkspaceLog};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

/// Single regular file inside a packed VM `/workspace` snapshot manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct WorkspaceFileEntry {
    #[n(0)]
    pub rel_path: String,
    #[n(1)]
    pub mode: u32,
    #[n(2)]
    pub digest: Digest32,
    #[n(3)]
    pub size_bytes: u64,
    /// The owner that the guest saw. Without one, the file keeps the owner that it has at the destination.
    #[n(4)]
    pub owner: Option<GuestOwner>,
}

/// A directory below the root of a packed `/workspace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct WorkspaceDirEntry {
    #[n(0)]
    pub rel_path: String,
    /// The permission bits, the sticky bit and the set-ID bits.
    #[n(1)]
    pub mode: u32,
    /// As in [`WorkspaceFileEntry`].
    #[n(2)]
    pub owner: Option<GuestOwner>,
}

/// Content-addressed manifest of the directories and regular files inside a VM `/workspace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct WorkspaceBundleManifest {
    #[n(0)]
    pub workspace_id: Option<String>,
    #[n(1)]
    pub root_digest: Digest32,
    #[n(2)]
    pub files: Vec<WorkspaceFileEntry>,
    /// Every directory below the root. A node that knows files only sends none.
    #[n(3)]
    pub dirs: Option<Vec<WorkspaceDirEntry>>,
    /// The owner of the root, as in [`WorkspaceFileEntry`].
    #[n(4)]
    pub owner: Option<GuestOwner>,
}

impl WorkspaceBundleManifest {
    pub fn new(
        workspace_id: Option<String>,
        owner: Option<GuestOwner>,
        dirs: Option<Vec<WorkspaceDirEntry>>,
        files: Vec<WorkspaceFileEntry>,
    ) -> Self {
        let root_digest = manifest_digest(owner, dirs.as_deref().unwrap_or_default(), &files);
        Self { workspace_id, root_digest, files, dirs, owner }
    }

    /// This state without what is as it was in `base` and is there in `local`. It keeps its digest, by which it is known.
    pub(crate) fn since(&self, base: &Self, local: &WorkspaceState) -> Self {
        let was_file: BTreeMap<&str, &WorkspaceFileEntry> = base.files.iter().map(|file| (file.rel_path.as_str(), file)).collect();
        let was_dir: BTreeMap<&str, &WorkspaceDirEntry> = base.dirs.iter().flatten().map(|dir| (dir.rel_path.as_str(), dir)).collect();
        let is_new_file = |file: &&WorkspaceFileEntry| {
            was_file.get(file.rel_path.as_str()) != Some(file) || !local.files.contains_key(&file.rel_path)
        };
        let is_new_dir = |dir: &&WorkspaceDirEntry| {
            was_dir.get(dir.rel_path.as_str()) != Some(dir) || !local.dirs.contains_key(&dir.rel_path)
        };
        Self {
            workspace_id: self.workspace_id.clone(),
            root_digest: self.root_digest,
            files: self.files.iter().filter(is_new_file).cloned().collect(),
            dirs: self.dirs.as_ref().map(|dirs| dirs.iter().filter(is_new_dir).cloned().collect()),
            owner: self.owner.filter(|_| self.owner != base.owner),
        }
    }
}

/// Cached local host capabilities advertised in `PeerMeta`.
#[derive(Debug, Clone)]
pub struct LocalHostCapabilities {
    pub runtimes: Vec<String>,
    pub gpus: Vec<String>,
    pub default_kernel: Option<String>,
    pub default_initrd: Option<String>,
    pub default_rootfs: Option<String>,
    pub cpu_cores: u32,
    pub mem_total_bytes: u64,
    /// What `core.vmm` is on this host, which decides the hosts that a microVM may move to and from, and what a microVM of the pool gets. `None` on a host that has no `core.vmm`.
    pub core_vmm_profile: Option<CoreVmmHostProfile>,
    /// The name that the operator gave the storage of this host, in [`STORAGE_DOMAIN_VAR`].
    pub storage_domain: Option<String>,
    /// The name that the operator gave the site of this host, in [`SITE_VAR`].
    pub site: Option<String>,
    /// The name that the operator gave the power feed of this host, in [`POWER_DOMAIN_VAR`].
    pub power_domain: Option<String>,
    /// The name that the operator gave the network which this host reaches the internet by, in [`ASN_VAR`].
    pub asn: Option<String>,
}

/// Environment variable with the name of the storage that this host keeps its disks on. Hosts that lose their storage together get one name.
pub const STORAGE_DOMAIN_VAR: &str = "FABRIC_STORAGE_DOMAIN";
/// Environment variable with the name of the site of this host. Hosts that one flood, fire or router failure can take get one name.
pub const SITE_VAR: &str = "FABRIC_SITE";
/// Environment variable with the name of the power feed of this host. Hosts behind one UPS or circuit get one name.
pub const POWER_DOMAIN_VAR: &str = "FABRIC_POWER_DOMAIN";
/// Environment variable with the autonomous system of the internet provider of this host.
pub const ASN_VAR: &str = "FABRIC_ASN";

/// The name in the environment variable `var`, unless it is empty.
fn declared(var: &str) -> Option<String> {
    std::env::var(var).ok().filter(|name| !name.is_empty())
}

impl LocalHostCapabilities {
    pub fn probe() -> Self {
        let mut runtimes = probe_host_runtimes();
        let mut core_vmm_profile = None;
        if runtimes.iter().any(|runtime| runtime == RuntimeId::CORE_VMM) {
            match CoreVmmDriver::new(CoreVmmDriver::find_worker_binary()).host_profile() {
                Ok(profile) => core_vmm_profile = Some(profile),
                Err(error) => {
                    eprintln!("fabricd: core.vmm does not run on this host: {error}");
                    runtimes.retain(|runtime| runtime != RuntimeId::CORE_VMM);
                }
            }
        }
        Self {
            core_vmm_profile,
            runtimes,
            gpus: probe_host_gpus(),
            default_kernel: probe_default_kernel(),
            default_initrd: probe_default_initrd(),
            default_rootfs: probe_default_rootfs(),
            cpu_cores: probe_cpu_cores(),
            mem_total_bytes: probe_mem_total_bytes(),
            storage_domain: declared(STORAGE_DOMAIN_VAR),
            site: declared(SITE_VAR),
            power_domain: declared(POWER_DOMAIN_VAR),
            asn: declared(ASN_VAR),
        }
    }
}

/// Validate a relative workspace path, rejecting absolute paths, `..`, or backslash escapes.
pub fn validate_safe_rel_path(rel: &str) -> FabricResult<PathBuf> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        return Err(FabricError::Denied(format!(
            "invalid workspace relative path '{rel}'"
        )));
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(FabricError::Denied(format!(
            "absolute workspace path rejected: '{rel}'"
        )));
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(FabricError::Denied(format!(
                    "path traversal rejected in workspace path '{rel}'"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(FabricError::Denied(format!(
            "empty normalized workspace path '{rel}'"
        )));
    }
    Ok(clean)
}

/// Collect regular files under `root` deterministically (skipping symlinks and special files).
pub fn collect_workspace_files(root: &Path) -> FabricResult<Vec<(String, u32, Vec<u8>)>> {
    let tree = WorkspaceTree::read(root, OwnerStore::Fixed)?;
    Ok(tree.files.into_iter().map(|file| (file.rel_path, file.mode, file.data)).collect())
}

/// Where the owners of the workspace of a microVM are. `virtiofsd` is what shares it if Cloud Hypervisor runs the microVM.
pub(crate) fn owner_store(runs_in_cloud_hypervisor: bool) -> OwnerStore {
    if runs_in_cloud_hypervisor {
        OwnerStore::of_virtiofsd()
    } else {
        OwnerStore::Recorded
    }
}

/// The directories and regular files of a workspace, in the order of their paths. Symbolic links, special files and what fabricd may not read are left out.
#[derive(Default)]
pub(crate) struct WorkspaceTree {
    pub(crate) owner: Option<GuestOwner>,
    pub(crate) dirs: Vec<WorkspaceDirEntry>,
    pub(crate) files: Vec<WorkspaceTreeFile>,
    /// The paths of what is there but in neither list, because a manifest cannot hold it or fabricd may not read it.
    pub(crate) left_out: Vec<PathBuf>,
}

pub(crate) struct WorkspaceTreeFile {
    pub(crate) rel_path: String,
    pub(crate) mode: u32,
    pub(crate) owner: Option<GuestOwner>,
    pub(crate) data: Vec<u8>,
}

impl WorkspaceTree {
    /// Empty if `root` is no directory.
    pub(crate) fn read(root: &Path, owners: OwnerStore) -> FabricResult<Self> {
        let mut tree = Self::default();
        if root.is_dir() {
            tree.owner = stored_owner(owners, root)?;
            tree.walk(root, root, owners)?;
            tree.dirs.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
            tree.files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        }
        Ok(tree)
    }

    /// This tree, or `Unsupported` if anything was left out, because a copy that is made from it would lose that.
    pub(crate) fn whole(self) -> FabricResult<Self> {
        match self.left_out.first() {
            None => Ok(self),
            Some(path) => Err(FabricError::Unsupported(format!(
                "a copy of the workspace cannot hold {}, which is no regular file or cannot be read",
                path.display()
            ))),
        }
    }

    fn walk(&mut self, root: &Path, dir: &Path, owners: OwnerStore) -> FabricResult<()> {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                self.left_out.push(dir.to_path_buf());
                return Ok(());
            }
            Err(e) => {
                return Err(FabricError::Transport(format!(
                    "read workspace {}: {e}",
                    dir.display()
                )));
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                self.left_out.push(path);
                continue;
            };
            let rel = path
                .strip_prefix(root)
                .map_err(|e| FabricError::InvalidState(format!("strip_prefix: {e}")))?;
            let rel_path = manifest_path(rel);
            if ft.is_dir() {
                self.dirs.push(WorkspaceDirEntry {
                    rel_path,
                    mode: mode_bits(&path, DIR_MODE),
                    owner: stored_owner(owners, &path)?,
                });
                self.walk(root, &path, owners)?;
            } else if ft.is_file() {
                let data = match fs::read(&path) {
                    Ok(d) => d,
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        self.left_out.push(path);
                        continue;
                    }
                    Err(e) => {
                        return Err(FabricError::Transport(format!(
                            "read {}: {e}",
                            path.display()
                        )));
                    }
                };
                self.files.push(WorkspaceTreeFile {
                    rel_path,
                    mode: mode_bits(&path, FILE_MODE),
                    owner: stored_owner(owners, &path)?,
                    data,
                });
            } else {
                self.left_out.push(path);
            }
        }
        Ok(())
    }
}

/// The bits of a mode that a manifest carries for a file, and for a directory.
const FILE_MODE: u32 = 0o777;
const DIR_MODE: u32 = 0o7777;

/// `rel` as a manifest spells it.
fn manifest_path(rel: &Path) -> String {
    rel.to_string_lossy().replace('\\', "/")
}

fn stored_owner(owners: OwnerStore, path: &Path) -> FabricResult<Option<GuestOwner>> {
    owners
        .get(path)
        .map_err(|e| FabricError::Transport(format!("owner of {}: {e}", path.display())))
}

/// Those of the bits `which` that the mode of the file or directory at `path` has.
fn mode_bits(path: &Path, which: u32) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|m| m.permissions().mode() & which)
            .unwrap_or(0o644)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, which);
        0o644
    }
}

/// Give the file or directory at `path` the mode `mode`. Does nothing where the host has no modes.
fn set_mode(path: &Path, mode: u32) -> FabricResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| FabricError::Transport(format!("chmod {}: {e}", path.display())))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

/// What a workspace directory holds, reduced to what decides whether it changed.
#[derive(Clone, Default)]
pub(crate) struct WorkspaceState {
    owner: Option<GuestOwner>,
    /// The mode and the owner of each directory below the root, by relative path.
    dirs: BTreeMap<String, (u32, Option<GuestOwner>)>,
    /// The permission bits, the size, the BLAKE3 digest and the owner of each regular file, by relative path.
    files: BTreeMap<String, (u32, u64, [u8; 32], Option<GuestOwner>)>,
}

impl WorkspaceState {
    pub(crate) fn of(tree: &WorkspaceTree) -> Self {
        Self {
            owner: tree.owner,
            dirs: tree.dirs.iter().map(|d| (d.rel_path.clone(), (d.mode, d.owner))).collect(),
            files: tree
                .files
                .iter()
                .map(|f| {
                    let digest = *blake3::hash(&f.data).as_bytes();
                    (f.rel_path.clone(), (f.mode, f.data.len() as u64, digest, f.owner))
                })
                .collect(),
        }
    }

    pub(crate) fn read(root: &Path, owners: OwnerStore) -> FabricResult<Self> {
        Ok(Self::of(&WorkspaceTree::read(root, owners)?))
    }

    /// The state of a workspace that nothing is known of but the owner of its root.
    pub(crate) fn unknown(root: &Path, owners: OwnerStore) -> FabricResult<Self> {
        Ok(Self { owner: stored_owner(owners, root)?, ..Self::default() })
    }

    /// Whether `now` holds something that this state does not, or holds it with other contents, mode or owner. What is missing from `now` does not count.
    pub(crate) fn has_news_in(&self, now: &Self) -> bool {
        self.owner != now.owner
            || now.dirs.iter().any(|(rel, dir)| self.dirs.get(rel) != Some(dir))
            || now.files.iter().any(|(rel, file)| self.files.get(rel) != Some(file))
    }

    /// Note in `log` what a [`FetchedWorkspace::write`] did that made `before` into this.
    pub(crate) fn note_since(&self, before: &Self, log: &WorkspaceLog) {
        for (rel, file) in &self.files {
            match before.files.get(rel) {
                Some(known) if known == file => {}
                // It was written again and may have other names.
                Some(_) => {
                    log.note(Path::new(rel), WorkspaceChange::Content { offset: 0, length: u64::MAX });
                    log.note(Path::new(rel), WorkspaceChange::Attributes);
                }
                None => log.note(Path::new(rel), WorkspaceChange::Name),
            }
        }
        for (rel, dir) in &self.dirs {
            match before.dirs.get(rel) {
                Some(known) if known == dir => {}
                Some(_) => log.note(Path::new(rel), WorkspaceChange::Attributes),
                None => log.note(Path::new(rel), WorkspaceChange::Name),
            }
        }
        if self.owner != before.owner {
            log.note(Path::new(""), WorkspaceChange::Attributes);
        }
    }

    pub(crate) fn hash(&self) -> Digest32 {
        let mut h = blake3::Hasher::new();
        h.update(b"fabric/local-ws-hash/v2");
        hash_owner(&mut h, self.owner);
        h.update(&(self.dirs.len() as u64).to_le_bytes());
        for (rel, (mode, owner)) in &self.dirs {
            hash_path(&mut h, rel);
            h.update(&mode.to_le_bytes());
            hash_owner(&mut h, *owner);
        }
        for (rel, (mode, size, digest, owner)) in &self.files {
            hash_path(&mut h, rel);
            h.update(&mode.to_le_bytes());
            h.update(&size.to_le_bytes());
            h.update(digest);
            hash_owner(&mut h, *owner);
        }
        Digest32(*h.finalize().as_bytes())
    }
}

fn hash_path(h: &mut blake3::Hasher, rel: &str) {
    h.update(&(rel.len() as u64).to_le_bytes());
    h.update(rel.as_bytes());
}

fn hash_owner(h: &mut blake3::Hasher, owner: Option<GuestOwner>) {
    match owner {
        None => h.update(&[0]),
        Some(GuestOwner { uid, gid }) => {
            h.update(&[1]).update(&uid.to_le_bytes()).update(&gid.to_le_bytes())
        }
    };
}

/// A manifest and the contents of its files, in their order.
pub(crate) struct FetchedWorkspace<'a> {
    pub(crate) manifest: &'a WorkspaceBundleManifest,
    pub(crate) contents: Vec<Vec<u8>>,
}

impl FetchedWorkspace<'_> {
    /// Write the directories and files into the workspace at `root`, and note in `state` what it holds then. Returns how many files had other contents.
    ///
    /// What the manifest names no owner for gets `default_owner`, or keeps its owner if that is `None`. What is there and not in the manifest stays as it is.
    ///
    /// `state` is right for what was written even if this fails halfway.
    pub(crate) fn write(
        &self,
        root: &Path,
        owners: OwnerStore,
        default_owner: Option<GuestOwner>,
        state: &mut WorkspaceState,
    ) -> FabricResult<u32> {
        let failed = |what: &str, path: &Path, e: std::io::Error| {
            FabricError::Transport(format!("{what} {}: {e}", path.display()))
        };
        let own = |path: &Path, owner: Option<GuestOwner>| match owner.or(default_owner) {
            Some(owner) => owners.set(path, owner).map_err(|e| failed("chown", path, e)),
            None => Ok(()),
        };

        // Every directory that has to be there, in an order with parents first, and what the manifest says of it.
        let mut dirs: BTreeMap<PathBuf, Option<&WorkspaceDirEntry>> = BTreeMap::new();
        for entry in self.manifest.dirs.iter().flatten() {
            dirs.insert(validate_safe_rel_path(&entry.rel_path)?, Some(entry));
        }
        let mut files = Vec::with_capacity(self.manifest.files.len());
        for (entry, data) in self.manifest.files.iter().zip(&self.contents) {
            files.push((entry, validate_safe_rel_path(&entry.rel_path)?, data));
        }
        let named: Vec<PathBuf> =
            dirs.keys().chain(files.iter().map(|(_, rel, _)| rel)).cloned().collect();
        for parent in named.iter().flat_map(|rel| rel.ancestors().skip(1)) {
            if !parent.as_os_str().is_empty() {
                dirs.entry(parent.to_path_buf()).or_insert(None);
            }
        }

        fs::create_dir_all(root).map_err(|e| failed("mkdir", root, e))?;
        for (rel, entry) in &dirs {
            let path = root.join(rel);
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_dir() => {}
                // Through a link the files would end up outside the workspace.
                Ok(_) => {
                    return Err(FabricError::Denied(format!("{} is no directory", path.display())));
                }
                Err(_) => fs::create_dir(&path).map_err(|e| failed("mkdir", &path, e))?,
            }
            if entry.is_some() {
                // The mode that the guest gave it may lock fabricd out. It is set at the end.
                set_mode(&path, mode_bits(&path, DIR_MODE) | 0o700)?;
            }
        }

        let mut written = 0u32;
        for (entry, rel, data) in files {
            let path = root.join(&rel);
            if fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_symlink()) {
                fs::remove_file(&path).map_err(|e| failed("replace link", &path, e))?;
            }
            if !with_owner_access(&path, || fs::read(&path)).is_ok_and(|found| found == *data) {
                with_owner_access(&path, || fs::write(&path, data))
                    .map_err(|e| failed("write", &path, e))?;
                written = written.saturating_add(1);
            }
            own(&path, entry.owner)?;
            set_mode(&path, entry.mode & FILE_MODE)?;
            state.files.insert(
                manifest_path(&rel),
                (
                    mode_bits(&path, FILE_MODE),
                    data.len() as u64,
                    *blake3::hash(data).as_bytes(),
                    stored_owner(owners, &path)?,
                ),
            );
        }
        for (rel, entry) in dirs.iter().rev() {
            let path = root.join(rel);
            own(&path, entry.and_then(|entry| entry.owner))?;
            if let Some(entry) = entry {
                set_mode(&path, entry.mode & DIR_MODE)?;
            }
            state.dirs.insert(
                manifest_path(rel),
                (mode_bits(&path, DIR_MODE), stored_owner(owners, &path)?),
            );
        }
        own(root, self.manifest.owner)?;
        state.owner = stored_owner(owners, root)?;
        Ok(written)
    }

    /// The paths of the files and directories that the manifest names an owner for, with an empty one for the root.
    fn owned(&self) -> BTreeSet<String> {
        let files = self.manifest.files.iter().map(|f| (&f.rel_path, f.owner));
        let dirs = self.manifest.dirs.iter().flatten().map(|d| (&d.rel_path, d.owner));
        let mut owned: BTreeSet<String> = files
            .chain(dirs)
            .filter(|(_, owner)| owner.is_some())
            .map(|(rel, _)| rel.clone())
            .collect();
        if self.manifest.owner.is_some() {
            owned.insert(String::new());
        }
        owned
    }
}

/// The workspace that a command got from the node that asked for it.
pub(crate) struct LentWorkspace {
    owners: OwnerStore,
    default_owner: Option<GuestOwner>,
    before: WorkspaceState,
    /// What the asking node named an owner for, as [`FetchedWorkspace::owned`] returns it.
    owned: BTreeSet<String>,
}

impl LentWorkspace {
    /// Write `fetched` into `root`, where a command is to run whose user owns what has no owner yet.
    pub(crate) fn write(
        fetched: &FetchedWorkspace<'_>,
        root: &Path,
        owners: OwnerStore,
        default_owner: Option<GuestOwner>,
    ) -> FabricResult<Self> {
        let mut before = WorkspaceState::default();
        fetched.write(root, owners, default_owner, &mut before)?;
        Ok(Self { owners, default_owner, before, owned: fetched.owned() })
    }

    /// For a command without a workspace of its own: whatever is in `root` afterwards is new.
    pub(crate) fn none(root: &Path, owners: OwnerStore) -> FabricResult<Self> {
        Ok(Self {
            owners,
            default_owner: None,
            before: WorkspaceState::unknown(root, owners)?,
            owned: BTreeSet::new(),
        })
    }

    /// What `root` holds now, if the command changed something. An owner that this node only assumed is left out, so the asking node does not take it for a change of the command.
    pub(crate) fn changed(&self, root: &Path) -> FabricResult<Option<WorkspaceTree>> {
        let mut tree = WorkspaceTree::read(root, self.owners)?;
        if !self.before.has_news_in(&WorkspaceState::of(&tree)) {
            return Ok(None);
        }
        let hide_assumed = |rel: &str, was_there: bool, owner: &mut Option<GuestOwner>| {
            if was_there && !self.owned.contains(rel) && *owner == self.default_owner {
                *owner = None;
            }
        };
        hide_assumed("", true, &mut tree.owner);
        for dir in &mut tree.dirs {
            let was_there = self.before.dirs.contains_key(&dir.rel_path);
            hide_assumed(&dir.rel_path, was_there, &mut dir.owner);
        }
        for file in &mut tree.files {
            let was_there = self.before.files.contains_key(&file.rel_path);
            hide_assumed(&file.rel_path, was_there, &mut file.owner);
        }
        Ok(Some(tree))
    }
}

/// Compute a deterministic BLAKE3 root digest over sorted `WorkspaceFileEntry` items, without their owners.
pub fn compute_workspace_root_digest(files: &[WorkspaceFileEntry]) -> Digest32 {
    let mut h = blake3::Hasher::new();
    h.update(b"fabric/workspace-manifest/v1");
    for f in files {
        hash_path(&mut h, &f.rel_path);
        h.update(&f.mode.to_le_bytes());
        h.update(&f.size_bytes.to_le_bytes());
        h.update(&f.digest.0);
    }
    Digest32(*h.finalize().as_bytes())
}

/// The root digest of a manifest. With neither directories nor owners it is that of the files, as on a node that knows no more.
fn manifest_digest(
    owner: Option<GuestOwner>,
    dirs: &[WorkspaceDirEntry],
    files: &[WorkspaceFileEntry],
) -> Digest32 {
    let of_files = compute_workspace_root_digest(files);
    if owner.is_none() && dirs.is_empty() && files.iter().all(|f| f.owner.is_none()) {
        return of_files;
    }
    let mut h = blake3::Hasher::new();
    h.update(b"fabric/workspace-manifest/v2");
    h.update(&of_files.0);
    hash_owner(&mut h, owner);
    for f in files {
        hash_owner(&mut h, f.owner);
    }
    for d in dirs {
        hash_path(&mut h, &d.rel_path);
        h.update(&d.mode.to_le_bytes());
        hash_owner(&mut h, d.owner);
    }
    Digest32(*h.finalize().as_bytes())
}

pub fn probe_host_runtimes() -> Vec<String> {
    if cfg!(target_os = "macos") {
        let mut rts = Vec::new();
        if cfg!(target_arch = "aarch64") {
            let major = std::process::Command::new("sw_vers")
                .args(["-productVersion"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .trim()
                        .split('.')
                        .next()
                        .and_then(|m| m.parse::<u32>().ok())
                })
                .unwrap_or(0);
            if major >= 15 {
                rts.push("core.vmm".to_string());
            }
        }
        rts.push("core.vz".to_string());
        rts.push("ext.apple/metal-objc2".to_string());
        rts
    } else {
        let mut rts = Vec::new();
        if cfg!(target_arch = "aarch64") && Path::new("/dev/kvm").exists() {
            rts.push("core.vmm".to_string());
        }
        rts.push("core.kvm".to_string());
        if Path::new("/dev/nvidia0").exists() {
            rts.push("ext.nvidia/cuda-rpc".to_string());
        }
        rts
    }
}

pub fn probe_host_gpus() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        if let Some(m) = devlease::probe_metal_device() {
            return vec![format!("{} (Metal)", m.name)];
        }
        let brand = std::process::Command::new("sysctl")
            .args(["-n", "machdep.cpu.brand_string"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty());
        match brand {
            Some(b) => vec![format!("{b} (Metal)")],
            None => vec!["Apple Metal".to_string()],
        }
    }
    #[cfg(target_os = "linux")]
    {
        let inv = devlease::scan_linux_host_devices().unwrap_or_default();
        let has_nvidia = !inv.nvidia_nodes.is_empty()
            || inv.accelerators().iter().any(|d| d.is_nvidia());
        if has_nvidia {
            let names = std::process::Command::new("nvidia-smi")
                .args(["--query-gpu=name", "--format=csv,noheader"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if names.is_empty() {
                vec!["NVIDIA GPU".to_string()]
            } else {
                names
            }
        } else if inv.accelerators().iter().any(|d| d.is_amd()) {
            vec!["AMD ROCm GPU".to_string()]
        } else {
            Vec::new()
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Vec::new()
    }
}

pub fn probe_default_kernel() -> Option<String> {
    if let Ok(k) = std::env::var("FABRIC_DEFAULT_KERNEL") {
        if !k.is_empty() && Path::new(&k).is_file() {
            return Some(k);
        }
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    for cand in ["Image", "vmlinuz"] {
        let p = home.join(".local/share/fabric").join(cand);
        if p.is_file() {
            return Some(p.display().to_string());
        }
    }
    None
}

pub fn probe_default_initrd() -> Option<String> {
    if let Ok(i) = std::env::var("FABRIC_DEFAULT_INITRD") {
        if !i.is_empty() && Path::new(&i).is_file() {
            return Some(i);
        }
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let p = home.join(".local/share/fabric/initrd.cpio");
    p.is_file().then(|| p.display().to_string())
}

pub fn probe_default_rootfs() -> Option<String> {
    if let Ok(r) = std::env::var("FABRIC_DEFAULT_ROOTFS") {
        if !r.is_empty() && Path::new(&r).is_file() {
            return Some(r);
        }
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let p = home.join(".local/share/fabric/rootfs.ext4");
    p.is_file().then(|| p.display().to_string())
}

pub fn probe_cpu_cores() -> u32 {
    std::thread::available_parallelism()
        .ok()
        .and_then(|n| u32::try_from(n.get()).ok())
        .unwrap_or(2)
}

pub fn probe_mem_total_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                if let Some(kb) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    return kb.saturating_mul(1024);
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(out) = std::process::Command::new("sysctl")
        .args(["-n", "hw.memsize"])
        .output()
    {
        if out.status.success() {
            if let Ok(bytes) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>() {
                return bytes;
            }
        }
    }
    8 << 30
}

/// Parse macOS `vm_stat` output and return reclaimable/available RAM in bytes
/// (`(Pages free + Pages inactive + Pages speculative + Pages purgeable) * page_size`).
pub fn parse_macos_vm_stat_available_bytes(vm_stat_output: &str) -> Option<u64> {
    let mut page_size: u64 = 16_384;
    let mut pages_free: u64 = 0;
    let mut pages_inactive: u64 = 0;
    let mut pages_spec: u64 = 0;
    let mut pages_purgeable: u64 = 0;
    let mut saw_any = false;
    for line in vm_stat_output.lines() {
        if let Some(rest) = line.split("page size of ").nth(1) {
            if let Some(num) = rest.split_whitespace().next() {
                if let Ok(ps) = num.parse::<u64>() {
                    if ps >= 4096 {
                        page_size = ps;
                    }
                }
            }
            continue;
        }
        let parse_val = |prefix: &str| -> Option<u64> {
            line.strip_prefix(prefix)
                .map(|r| r.trim().trim_end_matches('.'))
                .and_then(|s| s.parse::<u64>().ok())
        };
        if let Some(v) = parse_val("Pages free:") {
            pages_free = v;
            saw_any = true;
        } else if let Some(v) = parse_val("Pages inactive:") {
            pages_inactive = v;
            saw_any = true;
        } else if let Some(v) = parse_val("Pages speculative:") {
            pages_spec = v;
            saw_any = true;
        } else if let Some(v) = parse_val("Pages purgeable:") {
            pages_purgeable = v;
            saw_any = true;
        }
    }
    saw_any.then(|| {
        pages_free
            .saturating_add(pages_inactive)
            .saturating_add(pages_spec)
            .saturating_add(pages_purgeable)
            .saturating_mul(page_size)
    })
}

/// Probe currently available/free host RAM in bytes for PSI/headroom-aware scheduling.
pub fn probe_mem_free_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemAvailable:") {
                if let Some(kb) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    return kb.saturating_mul(1024);
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(out) = std::process::Command::new("vm_stat").output() {
        if out.status.success() {
            if let Some(bytes) =
                parse_macos_vm_stat_available_bytes(&String::from_utf8_lossy(&out.stdout))
            {
                return bytes;
            }
        }
    }
    probe_mem_total_bytes() / 2
}

/// Read `/proc/pressure/{cpu,memory}` `some avg10=` into basis points (`0..=10_000`).
pub fn probe_psi_some_avg10_bp(path: &str) -> u32 {
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            if let Some(rest) = line.trim().strip_prefix("some ") {
                for tok in rest.split_whitespace() {
                    if let Some(val) = tok.strip_prefix("avg10=") {
                        if let Ok(f) = val.parse::<f64>() {
                            return (f.clamp(0.0, 100.0) * 100.0).round() as u32;
                        }
                    }
                }
            }
        }
    }
    0
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const USER: GuestOwner = GuestOwner { uid: 1000, gid: 1001 };
    const OTHER: GuestOwner = GuestOwner { uid: 2000, gid: 2001 };

    fn file(rel: &str, mode: u32, owner: Option<GuestOwner>) -> WorkspaceFileEntry {
        WorkspaceFileEntry {
            rel_path: rel.into(),
            mode,
            digest: Digest32([1; 32]),
            size_bytes: 3,
            owner,
        }
    }

    fn dir(rel: &str, mode: u32, owner: Option<GuestOwner>) -> WorkspaceDirEntry {
        WorkspaceDirEntry { rel_path: rel.into(), mode, owner }
    }

    /// `manifest` with the text `text` in every file.
    fn fetched<'a>(manifest: &'a WorkspaceBundleManifest, text: &str) -> FetchedWorkspace<'a> {
        let contents = manifest.files.iter().map(|_| text.as_bytes().to_vec()).collect();
        FetchedWorkspace { manifest, contents }
    }

    fn recorded(root: &Path, rel: &str) -> Option<GuestOwner> {
        OwnerStore::Recorded.get(&root.join(rel)).unwrap()
    }

    #[test]
    fn a_manifest_without_owners_is_the_one_of_a_node_that_knows_none() {
        #[derive(Encode, Decode)]
        #[cbor(map)]
        struct OldFile {
            #[n(0)]
            rel_path: String,
            #[n(1)]
            mode: u32,
            #[n(2)]
            digest: Digest32,
            #[n(3)]
            size_bytes: u64,
        }
        #[derive(Encode, Decode)]
        #[cbor(map)]
        struct Old {
            #[n(0)]
            workspace_id: Option<String>,
            #[n(1)]
            root_digest: Digest32,
            #[n(2)]
            files: Vec<OldFile>,
        }

        let plain = WorkspaceBundleManifest::new(None, None, None, vec![file("a", 0o644, None)]);
        assert_eq!(plain.root_digest, compute_workspace_root_digest(&plain.files));
        let old = OldFile {
            rel_path: "a".into(),
            mode: 0o644,
            digest: Digest32([1; 32]),
            size_bytes: 3,
        };
        let old = Old { workspace_id: None, root_digest: plain.root_digest, files: vec![old] };
        let bytes = minicbor::to_vec(&old).unwrap();
        assert_eq!(minicbor::decode::<WorkspaceBundleManifest>(&bytes).unwrap(), plain);

        let dirs = Some(vec![dir("d", 0o755, Some(USER))]);
        let new = WorkspaceBundleManifest::new(None, Some(USER), dirs, vec![file("a", 0o644, Some(OTHER))]);
        let read: Old = minicbor::decode(&minicbor::to_vec(&new).unwrap()).unwrap();
        assert_eq!(read.files[0].rel_path, "a");
    }

    #[test]
    fn every_owner_and_directory_changes_the_digest_and_the_state() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("d")).unwrap();
        fs::write(root.path().join("a"), "x").unwrap();
        let state = || WorkspaceState::read(root.path(), OwnerStore::Recorded).unwrap();
        let mut seen = BTreeSet::from([state().hash().0]);
        for rel in ["", "d", "a"] {
            let before = state();
            OwnerStore::Recorded.set(&root.path().join(rel), USER).unwrap();
            assert!(before.has_news_in(&state()), "{rel}");
            assert!(seen.insert(state().hash().0), "{rel}");
        }
        fs::create_dir(root.path().join("e")).unwrap();
        assert!(seen.insert(state().hash().0));

        let of = |owner, dirs, file_owner| {
            WorkspaceBundleManifest::new(None, owner, dirs, vec![file("a", 0o644, file_owner)])
                .root_digest
                .0
        };
        let digests = BTreeSet::from([
            of(None, None, None),
            of(Some(USER), None, None),
            of(None, None, Some(USER)),
            of(None, None, Some(OTHER)),
            of(None, Some(vec![dir("d", 0o755, None)]), None),
            of(None, Some(vec![dir("d", 0o700, None)]), None),
            of(None, Some(vec![dir("d", 0o755, Some(USER))]), None),
        ]);
        assert_eq!(digests.len(), 7);
    }

    #[test]
    fn a_workspace_arrives_with_its_modes_and_owners_again_and_again() {
        let root = tempfile::tempdir().unwrap();
        let root = &root.path().join("ws");
        let dirs = vec![dir("locked", 0o500, Some(USER)), dir("locked/empty", 0o2770, None)];
        let mut files = vec![file("locked/secret", 0o400, Some(OTHER)), file("plain", 0o644, None)];
        for text in ["one", "two"] {
            // The second time, a new file goes into the directory that is locked by then.
            if text == "two" {
                files.push(file("locked/late", 0o600, Some(USER)));
            }
            let manifest =
                WorkspaceBundleManifest::new(None, None, Some(dirs.clone()), files.clone());
            let mut state = WorkspaceState::default();
            let written = fetched(&manifest, text)
                .write(root, OwnerStore::Recorded, None, &mut state)
                .unwrap();
            assert_eq!(written as usize, files.len(), "{text}");
            let mode = |rel: &str| {
                fs::metadata(root.join(rel)).unwrap().permissions().mode() & 0o7777
            };
            assert_eq!(
                ["locked", "locked/empty", "locked/secret", "plain"].map(mode),
                [0o500, 0o2770, 0o400, 0o644]
            );
            assert_eq!(
                ["", "locked", "locked/empty", "locked/secret", "plain"].map(|r| recorded(root, r)),
                [None, Some(USER), None, Some(OTHER), None]
            );
            assert_eq!(fs::read_to_string(root.join("locked/secret")).unwrap(), text);
            let now = WorkspaceState::read(root, OwnerStore::Recorded).unwrap();
            assert_eq!(state.hash().0, now.hash().0);
        }
        // So the directory can be removed.
        set_mode(&root.join("locked"), 0o700).unwrap();
    }

    #[test]
    fn a_command_owns_what_has_no_owner_and_the_asking_node_does_not_learn_of_it() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let files = vec![file("sub/none", 0o644, None), file("theirs", 0o600, Some(OTHER))];
        let manifest = WorkspaceBundleManifest::new(None, None, None, files);
        let lent =
            LentWorkspace::write(&fetched(&manifest, "one"), root, OwnerStore::Recorded, Some(USER))
                .unwrap();
        assert_eq!(
            ["", "sub", "sub/none", "theirs"].map(|rel| recorded(root, rel)),
            [Some(USER), Some(USER), Some(USER), Some(OTHER)]
        );
        assert!(lent.changed(root).unwrap().is_none());

        fs::write(root.join("sub/none"), "two").unwrap();
        fs::write(root.join("new"), "new").unwrap();
        OwnerStore::Recorded.set(&root.join("new"), USER).unwrap();
        OwnerStore::Recorded.set(&root.join("theirs"), USER).unwrap();
        let tree = lent.changed(root).unwrap().expect("a change");
        assert_eq!(tree.owner, None);
        assert_eq!(tree.dirs, [dir("sub", tree.dirs[0].mode, None)]);
        let owners: Vec<_> = tree.files.iter().map(|f| (f.rel_path.as_str(), f.owner)).collect();
        assert_eq!(owners, [("new", Some(USER)), ("sub/none", None), ("theirs", Some(USER))]);
    }

    #[test]
    fn a_link_in_a_workspace_leads_no_file_out_of_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, outside) = (&tmp.path().join("ws"), tmp.path().join("outside"));
        fs::create_dir(root).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("file"), "kept").unwrap();
        symlink(&outside, root.join("dir")).unwrap();
        symlink(outside.join("file"), root.join("file")).unwrap();
        let write = |rel: &str| {
            let manifest = WorkspaceBundleManifest::new(None, None, None, vec![file(rel, 0o644, None)]);
            fetched(&manifest, "new").write(root, OwnerStore::Recorded, None, &mut WorkspaceState::default())
        };
        assert!(matches!(write("dir/file"), Err(FabricError::Denied(_))));
        assert_eq!(write("file").unwrap(), 1);
        assert_eq!(fs::read_to_string(outside.join("file")).unwrap(), "kept");
        assert_eq!(fs::read_to_string(root.join("file")).unwrap(), "new");
    }
}
