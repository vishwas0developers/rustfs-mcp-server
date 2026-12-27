//! Keeps the local files a tool call reads or writes inside one directory
//! (`RUSTFS_MCP_LOCAL_DIR`).

use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

/// Resolve `raw` to the real path the tool may use: inside `root` once links,
/// junctions and short names are resolved, an existing file when `reading`,
/// and otherwise a file that does not exist yet.
pub(super) fn confine(root: &Path, raw: &str, reading: bool) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    let mut start = raw.chars();
    if matches!(
        (start.next(), start.next()),
        (Some('\\' | '/'), Some('\\' | '/'))
    ) {
        return Err("UNC and device paths are not allowed".into());
    }
    // On Windows this also refuses drive-relative (`C:name`) and `\name`.
    if !path.is_absolute() {
        return Err("the path must be absolute".into());
    }
    for component in path.components() {
        match component {
            Component::ParentDir => return Err("'..' is not allowed".into()),
            Component::Normal(name) => {
                let name = name.to_string_lossy();
                // `file:stream` names an alternate data stream; Windows drops
                // a trailing dot or space, so such a name is not what it says.
                if name.contains(':') || name.ends_with(['.', ' ']) {
                    return Err(format!("the name '{name}' is not allowed"));
                }
                refuse_env(&name)?;
            }
            _ => {}
        }
    }
    let root = std::fs::canonicalize(root)
        .map_err(|error| format!("RUSTFS_MCP_LOCAL_DIR cannot be resolved: {error}"))?;
    let resolved = if reading {
        let file = std::fs::canonicalize(path)
            .map_err(|error| format!("the file cannot be resolved: {error}"))?;
        if !file.is_file() {
            return Err("the path is not a file".into());
        }
        file
    } else {
        // `symlink_metadata` also sees a link whose target does not exist.
        match std::fs::symlink_metadata(path) {
            Ok(_) => return Err("the file exists and is never overwritten".into()),
            Err(error) if error.kind() != ErrorKind::NotFound => {
                return Err(format!("the path cannot be checked: {error}"));
            }
            Err(_) => {}
        }
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err("the path must name a file".into());
        };
        std::fs::canonicalize(parent)
            .map_err(|error| format!("the parent directory cannot be resolved: {error}"))?
            .join(name)
    };
    let inside = resolved
        .strip_prefix(&root)
        .map_err(|_| "the path is outside RUSTFS_MCP_LOCAL_DIR".to_string())?;
    // Again on the resolved names: a link may lead to a `.env` file.
    for component in inside.components() {
        refuse_env(&component.as_os_str().to_string_lossy())?;
    }
    Ok(resolved)
}

fn refuse_env(name: &str) -> Result<(), String> {
    if name.to_ascii_lowercase().starts_with(".env") {
        return Err("names starting with '.env' are not allowed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory holding `root/` (the allowed one) and `outside/`.
    fn layout() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("sub").join("in.txt"), b"in").unwrap();
        std::fs::write(root.join(".env.local"), b"secret").unwrap();
        std::fs::write(outside.join("out.txt"), b"out").unwrap();
        (dir, root, outside)
    }

    fn text(path: PathBuf) -> String {
        path.to_str().unwrap().to_string()
    }

    #[test]
    fn accepts_files_inside_the_directory() {
        let (_dir, root, _) = layout();
        let existing = text(root.join("sub").join("in.txt"));
        assert_eq!(
            confine(&root, &existing, true).unwrap(),
            std::fs::canonicalize(&existing).unwrap()
        );
        let new = confine(&root, &text(root.join("sub").join("new.bin")), false).unwrap();
        assert_eq!(new.file_name().unwrap(), "new.bin");
    }

    #[test]
    fn refuses_everything_else() {
        let (_dir, root, outside) = layout();
        let inside = text(root.join("sub").join("in.txt"));
        let out = text(outside.join("out.txt"));
        for reading in [true, false] {
            for path in [
                out.clone(),
                text(root.join("..").join("outside").join("new")),
                text(root.join(".env.local")),
                text(root.join(".ENV")),
                text(root.join("sub").join("in.txt:stream")),
                text(root.join("sub").join("new.")),
                "in.txt".to_string(),
                String::new(),
                r"\\server\share\file".to_string(),
                "//server/share/file".to_string(),
                format!(r"\\?\{inside}"),
            ] {
                assert!(confine(&root, &path, reading).is_err(), "{reading} {path}");
            }
        }
        // Reading needs a file; writing never replaces one.
        assert!(confine(&root, &text(root.join("absent")), true).is_err());
        assert!(confine(&root, &text(root.join("sub")), true).is_err());
        assert!(confine(&root, &inside, false).is_err());
        assert!(confine(&root, &text(outside.join("new")), false).is_err());
        assert!(confine(&root, &text(root.join("absent").join("new")), false).is_err());
        assert!(!root.join("absent").exists());
    }

    #[cfg(windows)]
    #[test]
    fn refuses_drive_relative_and_rooted_paths() {
        let (_dir, root, _) = layout();
        for path in [r"C:in.txt", r"\in.txt", "/in.txt"] {
            assert!(confine(&root, path, true).is_err(), "{path}");
            assert!(confine(&root, path, false).is_err(), "{path}");
        }
    }

    #[test]
    fn refuses_links_that_leave_the_directory() {
        let (_dir, root, outside) = layout();
        let link = root.join("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        // A junction needs no privilege on Windows, unlike a symbolic link.
        #[cfg(windows)]
        assert!(
            std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(&link)
                .arg(&outside)
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(confine(&root, &text(link.join("out.txt")), true).is_err());
        assert!(confine(&root, &text(link.join("new")), false).is_err());
    }
}
