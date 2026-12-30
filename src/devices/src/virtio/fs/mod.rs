//! The experimental VIRTIO_FS_F_SYNC feature (bit 1) appends per-CPU queues
//! after the hiprio and normal request queues. Device configuration reports the
//! little-endian sync queue count at byte 44, after the notification buffer
//! size slot. Synchronous queue i has index 1 + num_request_queues + i and
//! completes in the notifying vCPU thread.
//! Hiprio and normal requests use a worker and retain interrupt completions.

mod allowlist;
mod augment_fs;
mod device;
#[allow(dead_code)]
mod filesystem;
mod filtered;
pub mod fuse;
mod inode_alloc;
#[allow(dead_code)]
mod multikey;
mod null_fs;
mod read_only;
mod server;
pub mod virtual_entry;
mod worker;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
pub use linux::fs_utils;
#[cfg(target_os = "linux")]
pub use linux::passthrough;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "macos")]
pub use macos::fs_utils;
#[cfg(target_os = "macos")]
pub use macos::passthrough;
#[cfg(target_os = "windows")]
pub mod windows;
#[cfg(target_os = "windows")]
pub use windows::fs_utils;
#[cfg(target_os = "windows")]
pub use windows::passthrough;

use super::bindings;
use super::descriptor_utils;

pub use self::defs::uapi::VIRTIO_ID_FS as TYPE_FS;
pub use self::device::Fs;
pub use self::filesystem::ExportTable;

/// The address of the `len` bytes at `moffset` in the DAX window of `size` bytes at `base`, or
/// `None` when they do not lie in it. The guest chooses `moffset` and `len`, so their sum may
/// overflow.
fn window_address(base: u64, size: u64, moffset: u64, len: u64) -> Option<u64> {
    if moffset.checked_add(len)? > size {
        return None;
    }
    base.checked_add(moffset)
}

/// The mode of a new file: `umask` takes away permission bits only. The guest chooses all 32 bits of
/// both, and a umask over the file type would turn one type into another.
#[cfg(unix)]
fn new_mode(mode: u32, umask: u32) -> u32 {
    mode & !(umask & 0o777)
}

/// Whether MKNOD may make this file. The guest's kernel serves its own device nodes, so no guest needs
/// one of the host's. The character device 0:0 is an overlay file system's whiteout, and no device.
#[cfg(unix)]
fn may_mknod(mode: u32, rdev: u32) -> bool {
    let kind = mode & libc::S_IFMT as u32;
    kind != libc::S_IFBLK as u32 && (kind != libc::S_IFCHR as u32 || rdev == 0)
}

/// Guest file-data caching policy for a host-backed virtio-fs filesystem.
#[cfg_attr(
    feature = "ffi",
    ffier::export(cfg = "not(any(feature = \"tee\", feature = \"aws-nitro\"))")
)]
#[repr(u32)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum CachePolicy {
    /// Forward file-data I/O to the server without caching it in the guest. Use this when
    /// file contents may change outside the guest.
    Never = 0,
    /// Let the guest cache file data with close-to-open consistency: cached contents are
    /// invalidated when the file is opened again.
    #[default]
    Auto = 1,
    /// Keep cached file data across opens. Use this only when the filesystem has exclusive
    /// access to the shared directory.
    Always = 2,
    /// Like `Auto`, but keep cached data when the host file's mtime, ctime and size have not
    /// changed since its previous open, so opening a file does not drop pages other guest
    /// processes have mapped. A host process writing through a shared mapping may not update the
    /// mtime until the pages are flushed, and the guest can read stale data until then. Use this
    /// when host processes don't write to the shared files that way. Hosts other than Linux
    /// treat it as `Auto`.
    KeepUnchanged = 3,
}

impl FromStr for CachePolicy {
    type Err = &'static str;

    fn from_str(s: &str) -> result::Result<Self, Self::Err> {
        match s {
            "never" | "Never" | "NEVER" => Ok(CachePolicy::Never),
            "auto" | "Auto" | "AUTO" => Ok(CachePolicy::Auto),
            "always" | "Always" | "ALWAYS" => Ok(CachePolicy::Always),
            "keep-unchanged" | "KeepUnchanged" | "KEEP_UNCHANGED" => Ok(CachePolicy::KeepUnchanged),
            _ => Err("invalid cache policy"),
        }
    }
}

/// Permission semantics used by a host-backed virtio-fs filesystem.
#[cfg_attr(
    feature = "ffi",
    ffier::export(cfg = "not(any(feature = \"tee\", feature = \"aws-nitro\"))")
)]
#[repr(u32)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum PermissionSemantics {
    /// Emulate Linux ownership and permission semantics as closely as possible.
    #[default]
    LinuxComplete = 0,
    /// Report ownership as the requesting guest process's uid and gid, ignore ownership
    /// changes, and store permission bits on the host without idmaps. A Windows host
    /// keeps no permission bits, so they are stored in the WSL metadata extended
    /// attributes instead. On a Linux host every file is created as the server's own user.
    LinuxSimplified = 1,
    /// As `LinuxSimplified`, but report ownership as the uid and gid set with
    /// `set_fixed_owner`, so attributes are the same for every caller and stay cacheable.
    /// Supported on macOS and Linux hosts only.
    LinuxSimplifiedFixedOwner = 2,
}

mod defs {
    pub const FS_DEV_ID: &str = "virtio_fs";
    pub const QUEUE_SIZE: u16 = 1024;
    // High priority queue.
    #[allow(dead_code)]
    pub const HPQ_INDEX: usize = 0;
    // Request queue.
    pub const REQ_INDEX: usize = 1;

    pub mod uapi {
        pub const VIRTIO_ID_FS: u32 = 26;
        pub const VIRTIO_FS_F_SYNC: u32 = 1;
    }
}

use std::ffi::{FromBytesWithNulError, FromVecWithNulError};
use std::io;
use std::result;
use std::str::FromStr;

use descriptor_utils::Error as DescriptorError;

#[derive(Debug)]
pub enum FsError {
    /// The host does not implement the selected permission semantics.
    UnsupportedPermissionSemantics,
    /// Failed to decode protocol messages.
    DecodeMessage(io::Error),
    /// Failed to encode protocol messages.
    EncodeMessage(io::Error),
    /// Failed to create event fd.
    EventFd(std::io::Error),
    /// The guest failed to send a require extensions.
    MissingExtension,
    /// One or more parameters are missing.
    MissingParameter,
    /// A C string parameter is invalid.
    InvalidCString(FromBytesWithNulError),
    InvalidCString2(FromVecWithNulError),
    /// The `len` field of the header is too small.
    InvalidHeaderLength,
    /// The `size` field of the `SetxattrIn` message does not match the length
    /// of the decoded value.
    InvalidXattrSize((u32, usize)),
    QueueReader(DescriptorError),
    QueueWriter(DescriptorError),
}

type Result<T> = std::result::Result<T, FsError>;

#[cfg(test)]
mod window_tests {
    use super::window_address;

    #[test]
    fn a_range_outside_the_window_has_no_address() {
        assert_eq!(window_address(0x1000, 0x4000, 0x1000, 0x3000), Some(0x2000));
        assert_eq!(window_address(0x1000, 0x4000, 0x1000, 0x3001), None);
        // The sum wraps to 0, which is below the size.
        assert_eq!(
            window_address(0x10000, 0x4000, 0x2000u64.wrapping_neg(), 0x2000),
            None
        );
        assert_eq!(window_address(u64::MAX, 0x4000, 0x1000, 0x1000), None);
    }
}

#[cfg(all(test, unix))]
mod mknod_tests {
    use super::{may_mknod, new_mode};

    const REGULAR: u32 = libc::S_IFREG as u32;
    const LINK: u32 = libc::S_IFLNK as u32;
    const CHARACTER: u32 = libc::S_IFCHR as u32;
    const BLOCK: u32 = libc::S_IFBLK as u32;

    #[test]
    fn a_umask_changes_no_file_type() {
        assert_eq!(new_mode(REGULAR | 0o666, 0o022), REGULAR | 0o644);
        assert_eq!(new_mode(LINK | 0o600, 0o100000), LINK | 0o600);
        assert_eq!(new_mode(0o160600, 0o100000), 0o160600);
    }

    #[test]
    fn only_a_whiteout_is_made_of_the_device_types() {
        assert!(may_mknod(REGULAR, 0));
        assert!(may_mknod(CHARACTER, 0));
        assert!(!may_mknod(CHARACTER, 0x103));
        assert!(!may_mknod(BLOCK, 0));
    }
}
