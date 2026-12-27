#[allow(unused_imports)]
use clap::Args;
#[allow(unused_imports)]
use pqvcs_cli_core::display::escape;
#[allow(unused_imports)]
use pqvcs_cli_core::error::CliError;
#[allow(unused_imports)]
use pqvcs_cli_core::keys::{device_signer_for_profile, VerifiedKeyStore};
#[allow(unused_imports)]
use pqvcs_cli_core::keys::{ensure_key_store_outside_repo, Signer};
#[allow(unused_imports)]
use pqvcs_cli_core::ops::{record, OpIndex};
#[allow(unused_imports)]
use pqvcs_cli_core::prefs::{
    local_preferences_path, read_preferences_if_exists, validate_raw_value, write_preferences,
    LayeredPreferences, PrefKey,
};
#[allow(unused_imports)]
use pqvcs_cli_core::repo::{flush_dir, LockMode, Repo};
#[allow(unused_imports)]
use pqvcs_cli_core::temp_name;
#[allow(unused_imports)]
use pqvcs_cli_engine::wc::scan;
#[allow(unused_imports)]
use pqvcs_cli_engine::wc::tree::{flatten, EmptyDirs};
#[allow(unused_imports)]
use pqvcs_cli_git::BridgeContextGitExt;
#[allow(unused_imports)]
use pqvcs_cli_mutate::commands::init::format_init_summary;
#[allow(unused_imports)]
use pqvcs_cli_runtime::json;
#[allow(unused_imports)]
use pqvcs_cli_runtime::term::{Presentation, Style};
#[allow(unused_imports)]
use pqvcs_kernel::atomic_rename::rename_with_retry;
#[allow(unused_imports)]
use pqvcs_kernel::clock::{Clock, SystemClock};
#[allow(unused_imports)]
use pqvcs_kernel::crypto::keys::Profile;
#[allow(unused_imports)]
use pqvcs_kernel::encoding::Canonical;
#[allow(unused_imports)]
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
#[allow(unused_imports)]
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
#[allow(unused_imports)]
use pqvcs_kernel::record::op_type;
#[allow(unused_imports)]
use pqvcs_kernel::store::ObjectStore;
#[allow(unused_imports)]
use pqvcs_kernel::KernelError;
#[allow(unused_imports)]
use std::collections::BTreeMap;
#[allow(unused_imports)]
use std::fs;
#[allow(unused_imports)]
use std::io;
#[allow(unused_imports)]
use std::path::{Path, PathBuf};

#[test]
fn format_init_summary_preserves_plain_and_emits_ansi_when_colored() {
    let root = Path::new("/tmp/demo-repo");
    let plain = format_init_summary(
        root,
        "active",
        true,
        "default",
        "000000000001",
        3,
        Style::plain(),
    );
    assert_eq!(
        plain,
        concat!(
            "initialized ord repository at /tmp/demo-repo\n",
            "  git colocation: active\n",
            "  signing profile: default\n",
            "  device key: 000000000001\n",
            "  tracked files: 3\n",
            "next: ord status, ord save -m \"<message>\", ord agent -- <cmd>, ord proof create, ord verify\n",
        )
    );
    assert!(!plain.contains('\x1b'));

    let colored = format_init_summary(
        root,
        "active",
        true,
        "default",
        "000000000001",
        3,
        Style::colored(),
    );
    assert!(colored.contains("\x1b[1;32minitialized ord repository at\x1b[0m"));
    assert!(colored.contains("\x1b[35m/tmp/demo-repo\x1b[0m"));
    assert!(colored.contains("\x1b[1mgit colocation:\x1b[0m \x1b[1;32mactive\x1b[0m"));
    assert!(colored.contains("\x1b[1;34m000000000001\x1b[0m"));
    assert!(colored.contains("\x1b[1mnext:\x1b[0m"));
    assert!(colored.contains(
        "\x1b[2mord status, ord save -m \"<message>\", ord agent -- <cmd>, ord proof create, ord verify\x1b[0m"
    ));

    let off = format_init_summary(
        root,
        "off (skipped with --no-git)",
        false,
        "strict",
        "000000000002",
        0,
        Style::colored(),
    );
    assert!(off.contains("\x1b[2moff (skipped with --no-git)\x1b[0m"));
}
