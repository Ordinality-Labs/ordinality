#![allow(unused_imports)]
use pqvcs_cli_core::wc::portable::{NameFolding, Normalization};
use pqvcs_cli_wc::wc::scan::paths::{resolve_include_path, shown_path};
use std::fs;

#[test]
fn shown_path_strips_repo_root_and_falls_back_outside_root() {
    let f = pqvcs_cli_core::ops::test_support::fixture();
    let base = f.repo.root();
    let repo_root = base.join("ScanRepo");
    std::fs::create_dir(&repo_root).unwrap();

    let inside = repo_root.join(".git").join("info").join("exclude");
    assert_eq!(shown_path(&repo_root, &inside, false), b".git/info/exclude");

    let outside = base.join("ScanRepo-other").join("exclude");
    assert_eq!(
        shown_path(&repo_root, &outside, true),
        outside
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .map(|&b| if cfg!(windows) && b == b'\\' { b'/' } else { b })
            .collect::<Vec<u8>>()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let alias = base.join("scanrepo");
        if symlink(&repo_root, &alias).is_ok() {
            let via_alias = alias.join(".git").join("info").join("exclude");
            assert_eq!(
                shown_path(&repo_root, &via_alias, true),
                b".git/info/exclude"
            );
            assert_eq!(
                shown_path(&repo_root, &via_alias, false),
                via_alias.as_os_str().as_encoded_bytes()
            );
        }
    }

    #[cfg(windows)]
    {
        use std::path::PathBuf;

        let canon = std::fs::canonicalize(&repo_root).unwrap();
        let canon_str = canon.to_str().unwrap();
        let plain_str = canon_str.strip_prefix(r"\\?\").unwrap_or(canon_str);
        let plain_root = PathBuf::from(plain_str);
        let verbatim_file = PathBuf::from(format!(r"\\?\{plain_str}"))
            .join(".git")
            .join("info")
            .join("exclude");
        assert_eq!(
            shown_path(&plain_root, &verbatim_file, false),
            b".git/info/exclude"
        );
    }
}

#[cfg(unix)]
#[test]
fn resolve_include_path_stops_at_intermediate_symlink() {
    use std::os::unix::fs::symlink;

    let f = pqvcs_cli_core::ops::test_support::fixture();
    let root = f.repo.root();
    let external = root.parent().unwrap().join("include-symlink-outside");
    fs::create_dir_all(&external).unwrap();
    fs::write(external.join("Target.txt"), b"outside").unwrap();

    symlink(&external, root.join("Link")).unwrap();
    let folding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    assert_eq!(
        resolve_include_path(root, b"link/target.txt", folding),
        b"link/target.txt"
    );
}

#[cfg(windows)]
#[test]
fn resolve_include_path_stops_at_intermediate_windows_junction() {
    use std::process::Command;

    let f = pqvcs_cli_core::ops::test_support::fixture();
    let root = f.repo.root();
    let external = root.parent().unwrap().join("include-junction-outside");
    fs::create_dir_all(&external).unwrap();
    fs::write(external.join("Target.txt"), b"outside").unwrap();

    let junction = root.join("Link");
    let output = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&external)
        .output()
        .unwrap();
    if !output.status.success() {
        return;
    }
    let folding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    assert_eq!(
        resolve_include_path(root, b"link/target.txt", folding),
        b"link/target.txt"
    );
    let _ = fs::remove_dir(&junction);
}
