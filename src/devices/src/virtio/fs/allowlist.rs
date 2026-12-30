// Which paths of a share the guest may see.
//
// An allowlist names paths relative to the share's root. A directory above
// an allowed path ("partial") shows only the names that lead to one; an
// allowed path and everything below it pass through unchanged. A host
// shares its whole Nix store this way and a guest sees only its own
// closure, with no bind mounts on the host.
//
// Partial directories are tracked by the inode their lookup returned, with
// their path from the root. Inodes come from an `InodeAllocator`, which
// never reuses a number, so an entry stays valid after the guest forgets
// the inode.
//
// An allowlist read from a file reads it again when a lookup in a partial
// directory misses and the file has changed, so a host adds paths while
// the guest runs by appending them. The guest's kernel may hold a negative
// dentry for a name it looked up before: the guest drops its caches.
//
// Each line ends with a newline. Text after the last newline is an entry that
// is still being written, and is left out: the start of a path names a
// directory above it. A file read again cannot allow the whole share.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::{RwLock, RwLockReadGuard};
use std::time::{Duration, SystemTime};

use super::filesystem::{Context, DirEntry, Entry, FileSystem};
use super::fuse::ROOT_ID;
use crate::virtio::linux_errno;

type Inode = u64;
type Handle = u64;
type Name = Vec<u8>;

#[derive(Debug, Default)]
struct Node {
    children: HashMap<Name, Node>,
    /// An allowed path: nothing below it is filtered.
    allowed: bool,
}

impl Node {
    fn walk(&self, path: &[Name]) -> Option<&Node> {
        let mut node = self;
        for name in path {
            if node.allowed {
                return Some(node);
            }
            node = node.children.get(name)?;
        }
        Some(node)
    }
}

/// What a lookup of one name in a directory may return.
#[derive(Debug, PartialEq, Eq)]
enum Visibility {
    /// The directory is not partial: the name is not filtered.
    Unfiltered,
    /// The directory is partial and no allowed path goes through the name.
    Hidden,
    /// An allowed path goes through the name. `partial` says whether the
    /// name is a directory above an allowed path, whose inode is recorded.
    Shown { partial: bool },
}

/// What tells a changed file from an unchanged one.
type Signature = (u64, Option<SystemTime>);

#[derive(Debug)]
struct State {
    tree: Node,
    partial: HashMap<Inode, Vec<Name>>,
    signature: Option<Signature>,
}

impl State {
    /// Whether `name` in directory `parent` is visible.
    fn visibility(&self, parent: Inode, name: &[u8]) -> Visibility {
        let Some(path) = self.partial.get(&parent) else {
            return Visibility::Unfiltered;
        };
        let Some(node) = self.tree.walk(path) else {
            // A path the file listed once and lists no more.
            return Visibility::Hidden;
        };
        // Every directory lists "." and "..".
        if node.allowed || name == b"." || name == b".." {
            return Visibility::Unfiltered;
        }
        match node.children.get(name) {
            None => Visibility::Hidden,
            Some(child) => Visibility::Shown {
                partial: !child.allowed,
            },
        }
    }

    /// Records the inode a lookup of `name` in `parent` returned, for a
    /// name that `visibility` called partial.
    fn record(&mut self, parent: Inode, name: &[u8], inode: Inode) {
        if let Some(path) = self.partial.get(&parent) {
            let mut path = path.clone();
            path.push(name.to_vec());
            self.partial.insert(inode, path);
        }
    }

    /// Whether `inode` is a partial directory, whose listing is filtered.
    fn is_partial(&self, inode: Inode) -> bool {
        self.partial
            .get(&inode)
            .is_some_and(|path| self.tree.walk(path).is_none_or(|node| !node.allowed))
    }
}

#[derive(Debug)]
pub struct Allowlist {
    root: PathBuf,
    file: Option<PathBuf>,
    state: RwLock<State>,
}

/// Proof that no partial directory is recorded meanwhile.
pub struct Unchanging<'a>(#[allow(dead_code)] RwLockReadGuard<'a, State>);

fn invalid(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("allowlist path {}: {why}", path.display()),
    )
}

fn tree<I, P>(root: &Path, paths: I) -> io::Result<Node>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    let mut top = Node::default();
    for path in paths {
        let path = path.as_ref();
        let relative = if path.is_absolute() {
            path.strip_prefix(root)
                .map_err(|_| invalid(path, "not below the share's root"))?
        } else {
            path
        };
        let mut node = &mut top;
        for component in relative.components() {
            match component {
                Component::Normal(name) => {
                    node = node
                        .children
                        .entry(name.as_encoded_bytes().to_vec())
                        .or_default();
                }
                Component::CurDir => {}
                _ => return Err(invalid(path, "names a parent directory")),
            }
        }
        node.allowed = true;
    }
    Ok(top)
}

fn signature(file: &Path) -> io::Result<Signature> {
    let meta = fs::metadata(file)?;
    Ok((meta.len(), meta.modified().ok()))
}

fn read(file: &Path) -> io::Result<Vec<PathBuf>> {
    let text = fs::read_to_string(file)?;
    let whole = text.rfind('\n').map_or("", |end| &text[..end]);
    Ok(whole
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect())
}

impl Allowlist {
    #[cfg(test)]
    fn new<I, P>(root: &Path, paths: I) -> io::Result<Self>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        Self::with(root.to_path_buf(), None, tree(root, paths)?, None)
    }

    /// An allowlist for a share rooted at `root`, read from `file`, one path per
    /// line, and read again when it changes. A path is absolute and below `root`,
    /// or relative to it. A `root` path allows the whole share.
    pub fn from_file(root: &Path, file: &Path) -> io::Result<Self> {
        let signature = signature(file)?;
        let tree = tree(root, read(file)?)?;
        Self::with(
            root.to_path_buf(),
            Some(file.to_path_buf()),
            tree,
            Some(signature),
        )
    }

    fn with(
        root: PathBuf,
        file: Option<PathBuf>,
        tree: Node,
        signature: Option<Signature>,
    ) -> io::Result<Self> {
        let mut partial = HashMap::new();
        partial.insert(ROOT_ID, Vec::new());
        Ok(Self {
            root,
            file,
            state: RwLock::new(State {
                tree,
                partial,
                signature,
            }),
        })
    }

    /// `inner`, the share's own lookup of `name` in `parent`, when the guest may see the name.
    ///
    /// The verdict, the lookup and the record of a partial directory happen under one lock. The
    /// inode numbers are predictable and the requests of several queues run at once, so a guest
    /// could otherwise use a partial directory's inode before it is known as one.
    fn lookup(
        &self,
        parent: Inode,
        name: &[u8],
        inner: impl FnOnce() -> io::Result<Entry>,
    ) -> io::Result<Entry> {
        {
            let state = self.state.read().unwrap();
            if let Visibility::Unfiltered | Visibility::Shown { partial: false } =
                state.visibility(parent, name)
            {
                return inner();
            }
        }
        let mut state = self.state.write().unwrap();
        let mut verdict = state.visibility(parent, name);
        if verdict == Visibility::Hidden && self.reload(&mut state) {
            verdict = state.visibility(parent, name);
        }
        match verdict {
            Visibility::Hidden => Err(linux_errno::enoent()),
            Visibility::Unfiltered | Visibility::Shown { partial: false } => inner(),
            Visibility::Shown { partial: true } => {
                let entry = inner()?;
                state.record(parent, name, entry.inode);
                Ok(entry)
            }
        }
    }

    /// `inner.readdir`, without the names the guest may not see.
    #[allow(clippy::too_many_arguments)]
    pub fn readdir<T, F>(
        &self,
        inner: &T,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        size: u32,
        mut offset: u64,
        mut add_entry: F,
    ) -> io::Result<()>
    where
        T: FileSystem<Inode = Inode, Handle = Handle>,
        F: FnMut(DirEntry) -> io::Result<usize>,
    {
        let state = self.listing(inode);
        if !state.is_partial(inode) {
            return inner.readdir(ctx, inode, handle, size, offset, add_entry);
        }
        // An empty reply is the end of the directory to the guest, so a part of it that is all
        // hidden is passed over here.
        loop {
            let mut shown = false;
            let mut hidden = None;
            inner.readdir(ctx, inode, handle, size, offset, |entry| {
                if state.visibility(inode, entry.name) == Visibility::Hidden {
                    hidden = Some(entry.offset);
                    // Not 0, which the passthrough reads as a full buffer.
                    return Ok(1);
                }
                shown = true;
                add_entry(entry)
            })?;
            match hidden {
                Some(last) if !shown => offset = last,
                _ => return Ok(()),
            }
        }
    }

    /// `inner.readdirplus`, without the names the guest may not see.
    ///
    /// The passthrough looks up each entry before it hands it over, which would give a hidden
    /// file an inode for that moment. A partial directory is listed without attributes instead,
    /// and the guest looks up the names it wants.
    #[allow(clippy::too_many_arguments)]
    pub fn readdirplus<T, F>(
        &self,
        inner: &T,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        size: u32,
        offset: u64,
        mut add_entry: F,
    ) -> io::Result<()>
    where
        T: FileSystem<Inode = Inode, Handle = Handle>,
        F: FnMut(DirEntry, Entry) -> io::Result<usize>,
    {
        {
            let state = self.state.read().unwrap();
            if !state.is_partial(inode) {
                return inner.readdirplus(ctx, inode, handle, size, offset, add_entry);
            }
        }
        self.readdir(inner, ctx, inode, handle, size, offset, |entry| {
            add_entry(entry, Entry::without_attributes())
        })
    }

    /// Allows a change to `inodes` while the result lives: EACCES when one of them is a partial
    /// directory.
    pub fn change(&self, inodes: &[Inode]) -> io::Result<Unchanging<'_>> {
        let state = self.state.read().unwrap();
        if inodes.iter().any(|&inode| state.is_partial(inode)) {
            return Err(linux_errno::eacces());
        }
        Ok(Unchanging(state))
    }

    /// Runs `forget` for the inodes that are not recorded as partial.
    ///
    /// A partial directory keeps its inode, and with it its one record: a guest that looks it up
    /// and forgets it again and again would otherwise add a record each time.
    pub fn forget(&self, requests: Vec<(Inode, u64)>, forget: impl FnOnce(Vec<(Inode, u64)>)) {
        let state = self.state.read().unwrap();
        forget(
            requests
                .into_iter()
                .filter(|(inode, _)| !state.partial.contains_key(inode))
                .collect(),
        )
    }

    /// The state to list directory `inode` with, read again first if the file changed.
    fn listing(&self, inode: Inode) -> RwLockReadGuard<'_, State> {
        let state = self.state.read().unwrap();
        if !state.is_partial(inode) {
            return state;
        }
        drop(state);
        self.reload(&mut self.state.write().unwrap());
        self.state.read().unwrap()
    }

    /// Reads the file again if it changed; whether it did.
    fn reload(&self, state: &mut State) -> bool {
        let Some(file) = &self.file else {
            return false;
        };
        let Ok(now) = signature(file) else {
            return false;
        };
        if state.signature == Some(now) {
            return false;
        }
        match read(file).and_then(|paths| tree(&self.root, paths)) {
            Ok(tree) if tree.allowed && !state.tree.allowed => {
                log::warn!("allowlist {}: names the share's root", file.display());
                false
            }
            Ok(tree) => {
                state.tree = tree;
                state.signature = Some(now);
                true
            }
            Err(e) => {
                log::warn!("allowlist {}: {e}", file.display());
                false
            }
        }
    }

    /// Forgets the inodes of an earlier activation, whose numbers the next one gives out again.
    pub fn reset(&self) {
        self.destroy(|| ());
    }

    /// Runs `destroy`, which drops every inode of the share, and drops their records with them. No
    /// lookup runs meanwhile.
    pub fn destroy(&self, destroy: impl FnOnce()) {
        let mut state = self.state.write().unwrap();
        destroy();
        state.partial = HashMap::from([(ROOT_ID, Vec::new())]);
    }
}

/// A share's `lookup` of `name` in `parent` through its `allowlist`, with `inner` the
/// passthrough's own.
///
/// With a `negative` timeout above zero, a name that does not exist and a name the allowlist
/// hides are negative entries the guest caches that long. virtio-fs has no notification queue,
/// so the host cannot drop a cached entry: a path appended to the allowlist shows only once its
/// negative entry expires. With zero, both are `ENOENT`, as a share without the timeout answers.
pub fn lookup(
    allowlist: Option<&Allowlist>,
    negative: Duration,
    parent: Inode,
    name: &[u8],
    inner: impl FnOnce() -> io::Result<Entry>,
) -> io::Result<Entry> {
    let result = match allowlist {
        Some(allowlist) => allowlist.lookup(parent, name, inner),
        None => inner(),
    };
    match result {
        Err(e)
            if !negative.is_zero()
                && (e.raw_os_error() == Some(libc::ENOENT)
                    || e.raw_os_error() == linux_errno::enoent().raw_os_error()) =>
        {
            Ok(Entry::negative(negative))
        }
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    impl Allowlist {
        pub fn partial_directories(&self) -> usize {
            self.state.read().unwrap().partial.len()
        }

        fn visibility(&self, parent: Inode, name: &[u8]) -> Visibility {
            self.state.read().unwrap().visibility(parent, name)
        }

        fn record(&self, parent: Inode, name: &[u8], inode: Inode) {
            self.state.write().unwrap().record(parent, name, inode)
        }

        fn is_partial(&self, inode: Inode) -> bool {
            self.state.read().unwrap().is_partial(inode)
        }
    }

    fn found(inode: Inode) -> io::Result<Entry> {
        Ok(Entry {
            inode,
            ..Entry::without_attributes()
        })
    }

    fn store() -> Allowlist {
        Allowlist::new(
            Path::new("/nix"),
            [
                "/nix/store/aaa-hello",
                "store/bbb-glibc",
                "/nix/store/aaa-hello/bin",
            ],
        )
        .unwrap()
    }

    #[test]
    fn the_root_shows_only_the_way_to_an_allowed_path() {
        let list = store();
        assert!(list.is_partial(ROOT_ID));
        assert_eq!(list.visibility(ROOT_ID, b"var"), Visibility::Hidden);
        assert_eq!(
            list.visibility(ROOT_ID, b"store"),
            Visibility::Shown { partial: true }
        );
    }

    #[test]
    fn an_entry_counts_once_its_line_is_whole() {
        let dir = utils::tempdir::TempDir::new().unwrap();
        let root = dir.as_path();
        let file = root.join("paths");
        let line = |name: &str| format!("{}/store/{name}\n", root.display());
        fs::write(&file, line("aaa")).unwrap();
        let list = Allowlist::from_file(root, &file).unwrap();
        list.record(ROOT_ID, b"store", 7);
        let shown = |name: &[u8]| list.lookup(7, name, || found(9)).is_ok();
        let mut append = fs::OpenOptions::new().append(true).open(&file).unwrap();

        write!(append, "{}/store/", root.display()).unwrap();
        assert!(!shown(b"bbb"));
        assert!(shown(b"aaa"));
        writeln!(append, "ccc").unwrap();
        assert!(shown(b"ccc"));
        assert!(!shown(b"bbb"));
        writeln!(append, "{}", root.display()).unwrap();
        assert!(!shown(b"bbb"));
    }

    #[test]
    fn a_partial_directory_is_filtered_once_recorded() {
        let list = store();
        assert_eq!(list.visibility(7, b"ccc-other"), Visibility::Unfiltered);
        list.record(ROOT_ID, b"store", 7);
        assert!(list.is_partial(7));
        assert_eq!(list.visibility(7, b"ccc-other"), Visibility::Hidden);
        assert_eq!(
            list.visibility(7, b"aaa-hello"),
            Visibility::Shown { partial: false }
        );
        assert_eq!(list.visibility(7, b".."), Visibility::Unfiltered);
    }

    #[test]
    fn below_an_allowed_path_nothing_is_filtered() {
        let list = store();
        list.record(ROOT_ID, b"store", 7);
        // aaa-hello is allowed, so its inode is never recorded.
        assert_eq!(list.visibility(8, b"anything"), Visibility::Unfiltered);
        assert!(!list.is_partial(8));
    }

    #[test]
    fn the_root_itself_allows_everything() {
        let list = Allowlist::new(Path::new("/nix"), ["/nix"]).unwrap();
        assert!(!list.is_partial(ROOT_ID));
        assert_eq!(list.visibility(ROOT_ID, b"var"), Visibility::Unfiltered);
    }

    #[test]
    fn a_path_outside_the_root_or_with_dotdot_is_refused() {
        assert!(Allowlist::new(Path::new("/nix"), ["/etc/passwd"]).is_err());
        assert!(Allowlist::new(Path::new("/nix"), ["store/../var"]).is_err());
    }

    #[test]
    fn a_path_appended_to_the_file_shows_on_the_next_miss() {
        let dir = std::env::temp_dir().join(format!("allowlist-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("paths");
        fs::write(&file, "/nix/store/aaa-hello\n").unwrap();
        let list = Allowlist::from_file(Path::new("/nix"), &file).unwrap();
        list.record(ROOT_ID, b"store", 7);
        assert!(list.lookup(7, b"ccc-new", || found(8)).is_err());
        let mut appended = fs::OpenOptions::new().append(true).open(&file).unwrap();
        writeln!(appended, "/nix/store/ccc-new").unwrap();
        drop(appended);
        assert_eq!(list.lookup(7, b"ccc-new", || found(8)).unwrap().inode, 8);
        assert_eq!(
            list.visibility(7, b"aaa-hello"),
            Visibility::Shown { partial: false }
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_new_activation_forgets_the_recorded_inodes() {
        let list = store();
        list.lookup(ROOT_ID, b"store", || found(7)).unwrap();
        assert!(list.is_partial(7));
        list.reset();
        assert!(!list.is_partial(7));
        assert!(list.is_partial(ROOT_ID));
    }

    fn absent() -> io::Result<Entry> {
        Err(io::Error::from_raw_os_error(libc::ENOENT))
    }

    const NEGATIVE: Duration = Duration::from_secs(60);

    #[test]
    fn a_missing_name_is_a_cached_negative_entry_only_with_a_timeout() {
        let err = lookup(None, Duration::ZERO, ROOT_ID, b"x", absent)
            .err()
            .expect("an error");
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
        let entry = lookup(None, NEGATIVE, ROOT_ID, b"x", absent).unwrap();
        assert_eq!((entry.inode, entry.entry_timeout), (0, NEGATIVE));
    }

    #[test]
    fn a_hidden_name_is_negative_and_never_reaches_the_share() {
        let list = store();
        let entry = lookup(Some(&list), NEGATIVE, ROOT_ID, b"var", || {
            panic!("a hidden name must not be looked up")
        })
        .unwrap();
        assert_eq!((entry.inode, entry.entry_timeout), (0, NEGATIVE));
    }

    #[test]
    fn a_found_partial_directory_is_still_recorded() {
        let list = store();
        let entry = lookup(Some(&list), NEGATIVE, ROOT_ID, b"store", || found(7)).unwrap();
        assert_eq!(entry.inode, 7);
        assert!(list.is_partial(7));
        assert_eq!(list.visibility(7, b"ccc-other"), Visibility::Hidden);
    }

    #[test]
    fn another_error_is_not_turned_into_a_negative_entry() {
        let err = lookup(None, NEGATIVE, ROOT_ID, b"x", || {
            Err(io::Error::from_raw_os_error(libc::EACCES))
        })
        .err()
        .expect("an error");
        assert_eq!(err.raw_os_error(), Some(libc::EACCES));
    }

    #[cfg(unix)]
    mod share {
        use super::*;
        use std::ffi::CString;
        use std::sync::Arc;

        use utils::tempdir::TempDir;

        use super::super::super::augment_fs::AugmentFs;
        use super::super::super::filesystem::FsOptions;
        use super::super::super::inode_alloc::InodeAllocator;
        use super::super::super::passthrough;
        use super::super::super::read_only::PassthroughFsRo;

        const CTX: Context = Context {
            uid: 0,
            gid: 0,
            pid: 0,
        };
        // More names than one reply holds.
        const HIDDEN: usize = 500;

        struct Share {
            dir: TempDir,
            fs: PassthroughFsRo,
            inodes: Arc<InodeAllocator>,
        }

        /// A share whose `store` holds many hidden files, and `zzz-shown` alone listed.
        fn share() -> Share {
            let dir = TempDir::new().unwrap();
            let store = dir.as_path().join("store");
            fs::create_dir(&store).unwrap();
            for i in 0..HIDDEN {
                fs::write(store.join(format!("{i:03}-hidden")), b"secret").unwrap();
            }
            fs::create_dir(store.join("zzz-shown")).unwrap();
            fs::write(store.join("zzz-shown/file"), b"public").unwrap();
            let paths = dir.as_path().join("paths");
            fs::write(&paths, "store/zzz-shown\n").unwrap();

            let cfg = passthrough::Config {
                root_dir: dir.as_path().to_path_buf(),
                ..Default::default()
            };
            let inodes = Arc::new(InodeAllocator::new());
            let list = Allowlist::from_file(dir.as_path(), &paths).unwrap();
            let fs = PassthroughFsRo::new(cfg, inodes.clone())
                .unwrap()
                .with_allowlist(Some(Arc::new(list)));
            fs.init(FsOptions::empty()).unwrap();
            Share { dir, fs, inodes }
        }

        impl Share {
            fn lookup(&self, parent: Inode, name: &str) -> io::Result<Inode> {
                let name = CString::new(name).unwrap();
                Ok(self.fs.lookup(CTX, parent, &name)?.inode)
            }

            fn list(&self, inode: Inode, plus: bool) -> Vec<String> {
                let handle = self.fs.opendir(CTX, inode, 0).unwrap().0.unwrap();
                let mut names = Vec::new();
                let mut offset = 0;
                loop {
                    let before = names.len();
                    let mut last = offset;
                    let mut add = |entry: DirEntry| {
                        last = entry.offset;
                        names.push(String::from_utf8(entry.name.to_vec()).unwrap());
                        Ok(1)
                    };
                    if plus {
                        self.fs
                            .readdirplus(CTX, inode, handle, 1024, offset, |entry, _| add(entry))
                    } else {
                        self.fs.readdir(CTX, inode, handle, 1024, offset, add)
                    }
                    .unwrap();
                    if names.len() == before {
                        break;
                    }
                    offset = last;
                }
                names.retain(|name| name != "." && name != "..");
                names
            }
        }

        #[test]
        fn a_listing_shows_a_listed_name_behind_many_hidden_ones() {
            let share = share();
            let store = share.lookup(ROOT_ID, "store").unwrap();
            for plus in [false, true] {
                assert_eq!(share.list(ROOT_ID, plus), ["store"]);
                assert_eq!(share.list(store, plus), ["zzz-shown"]);
            }
            let shown = share.lookup(store, "zzz-shown").unwrap();
            assert_eq!(share.list(shown, true), ["file"]);
        }

        #[test]
        fn a_listing_or_a_miss_gives_a_hidden_name_no_inode() {
            let share = share();
            let store = share.lookup(ROOT_ID, "store").unwrap();
            let before = share.inodes.next();
            share.list(store, true);
            for name in ["000-hidden", "nowhere"] {
                let err = share.lookup(store, name).unwrap_err();
                assert_eq!(err.raw_os_error(), linux_errno::enoent().raw_os_error());
            }
            assert_eq!(share.inodes.next(), before + 1);
        }

        /// No guest kernel sends such a name, but a guest that runs its own can.
        #[test]
        fn a_name_that_is_a_path_reaches_no_hidden_file() {
            let share = share();
            let guest = AugmentFs::new(share.fs, &share.inodes, Vec::new(), None);
            let look = |parent, name| guest.lookup(CTX, parent, name).map(|entry| entry.inode);
            let store = look(ROOT_ID, c"store").unwrap();
            let shown = look(store, c"zzz-shown").unwrap();
            let absolute = share.dir.as_path().join("store/000-hidden");
            let absolute = CString::new(absolute.to_str().unwrap()).unwrap();
            for (parent, name) in [
                (shown, c"../000-hidden"),
                (shown, c".."),
                (ROOT_ID, c".."),
                (shown, &absolute),
            ] {
                let err = look(parent, name).expect_err("a name outside its directory");
                assert_eq!(err.raw_os_error(), linux_errno::einval().raw_os_error());
            }
            assert!(look(shown, c"file").is_ok());
        }

        /// One thread looks the partial directory up while the others use the inode number it is
        /// about to get, as the queues of a guest with several CPUs can.
        #[test]
        fn a_guessed_inode_of_a_partial_directory_is_filtered_at_once() {
            let share = share();
            let hidden = c"000-hidden";
            for _ in 0..500 {
                let next = share.inodes.next() + 1;
                std::thread::scope(|scope| {
                    for _ in 0..3 {
                        scope.spawn(|| {
                            for _ in 0..20 {
                                assert!(share.fs.lookup(CTX, next, hidden).is_err());
                            }
                        });
                    }
                    let store = share.lookup(ROOT_ID, "store").unwrap();
                    assert_eq!(store, next);
                });
                // The directory keeps its inode until the guest mounts the share again.
                share.fs.destroy();
                share.fs.init(FsOptions::empty()).unwrap();
            }
            assert!(share.dir.as_path().join("store/000-hidden").exists());
        }
    }
}
