//! Pin directory components without imposing private modes on system ancestors.
use std::path::{Component, Path};

use rustix::{
    fd::{AsFd, OwnedFd},
    fs::{self, CWD, FileType, Mode, OFlags},
    io::{Errno, Result},
    process::geteuid,
};

fn open_dir(parent: impl AsFd, name: &Path) -> Result<OwnedFd> {
    fs::openat(
        parent,
        name,
        OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

fn private(fd: OwnedFd) -> Result<OwnedFd> {
    let st = fs::fstat(&fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != geteuid().as_raw()
        || st.st_mode & 0o7777 != 0o700
    {
        return Err(Errno::ACCESS);
    }
    Ok(fd)
}

pub(crate) fn private_child(parent: &OwnedFd, name: &Path) -> Result<OwnedFd> {
    private(open_dir(parent, name)?)
}

pub(crate) fn private_dir(path: &Path) -> Result<OwnedFd> {
    if path.as_os_str().is_empty() || path.components().any(|c| c == Component::ParentDir) {
        return Err(Errno::INVAL);
    }
    let mut dir = open_dir(CWD, Path::new(if path.is_absolute() { "/" } else { "." }))?;
    // macOS exposes these root-owned system aliases for /private/{tmp,var}.
    #[cfg(target_os = "macos")]
    if path.starts_with("/tmp") || path.starts_with("/var") {
        dir = open_dir(dir, Path::new("private"))?;
    }
    for part in path.components() {
        if let Component::Normal(name) = part {
            dir = open_dir(dir, Path::new(name))?;
        }
    }
    private(dir)
}
