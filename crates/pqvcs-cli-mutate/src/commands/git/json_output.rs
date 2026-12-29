//! JSON payload formatting helpers for `ord git` subcommands.

use crate::git::import::ImportSummary;
use crate::git::sync::{ExportSummary, RefChangeKind};
use crate::json;
use crate::CliError;

use super::remote::RemoteEntry;
use super::FetchArgs;

/// Stable schema tag for `ord git colocate --json` payloads.
pub(crate) const GIT_COLOCATE_JSON_SCHEMA: &str = "pqvcs/git-colocate/v1";
/// Stable schema tag for `ord git sync --json` payloads.
pub(crate) const GIT_SYNC_JSON_SCHEMA: &str = "pqvcs/git-sync/v1";
/// Stable schema tag for `ord clone --json` / `ord git clone --json` payloads.
pub(crate) const GIT_CLONE_JSON_SCHEMA: &str = "pqvcs/clone/v1";
/// Stable schema tag for `ord fetch --json` / `ord git fetch --json` payloads.
pub(crate) const GIT_FETCH_JSON_SCHEMA: &str = "pqvcs/git-fetch/v1";
/// Stable schema tag for `ord pull --json` / `ord git pull --json` payloads.
pub(crate) const GIT_PULL_JSON_SCHEMA: &str = "pqvcs/pull/v1";
/// Stable schema tag for `ord push --json` / `ord git push --json` payloads.
pub(crate) const GIT_PUSH_JSON_SCHEMA: &str = "pqvcs/git-push/v1";
/// Stable schema tag for `ord git remote --json` payloads.
pub(crate) const GIT_REMOTE_JSON_SCHEMA: &str = "pqvcs/git-remote/v1";

pub(super) fn print_mapping_json(
    ctx: &super::RunContext,
    entries: &[(String, String)],
    warnings: &[&str],
) -> Result<(), CliError> {
    json::print_success_stream(ctx, "git mapping", |w| {
        w.object(|obj| {
            obj.field_array("entries", |arr| {
                for (git, revision) in entries {
                    arr.object(|item| {
                        item.field_str("git", git);
                        item.field_str("revision", revision);
                    });
                }
            });
            if !warnings.is_empty() {
                obj.field_array("warnings", |arr| {
                    for warning in warnings {
                        arr.str(warning);
                    }
                });
            }
        });
    })
}

pub(super) fn format_colocate_json(already_colocated: bool) -> String {
    json::success_stream("git colocate", 256, |w| {
        w.object(|obj| {
            obj.field_str("schema", GIT_COLOCATE_JSON_SCHEMA);
            obj.field_bool("already_colocated", already_colocated);
            obj.field_bool("colocated", true);
        });
    })
}

pub(super) fn format_sync_json(
    import_summary: &ImportSummary,
    export_summary: &ExportSummary,
) -> String {
    let mut combined_import = import_summary.clone();
    combined_import.extend(export_summary.reimported.clone());
    let changed = !(combined_import.is_empty()
        && export_summary.commits == 0
        && export_summary.updates.is_empty()
        && export_summary.head.is_none()
        && export_summary.warnings.is_empty());
    json::success_stream("git sync", 384, |w| {
        w.object(|obj| {
            obj.field_str("schema", GIT_SYNC_JSON_SCHEMA);
            obj.field_bool("changed", changed);
            obj.field_u64("imported_commits", combined_import.commits as u64);
            obj.field_array("parked_refs", |arr| {
                for r in &combined_import.parked_refs {
                    arr.str(&String::from_utf8_lossy(r));
                }
            });
            obj.field_u64("exported_commits", export_summary.commits as u64);
            obj.field_array("updated_refs", |arr| {
                for update in &export_summary.updates {
                    let action = match update.kind {
                        RefChangeKind::Created => "created",
                        RefChangeKind::Updated => "updated",
                        RefChangeKind::Deleted => "deleted",
                    };
                    arr.object(|u| {
                        u.field_str("action", action);
                        u.field_str("name", &String::from_utf8_lossy(&update.name));
                    });
                }
            });
        });
    })
}

pub(super) fn format_fetch_json(
    command: &str,
    args: &FetchArgs,
    imported: &ImportSummary,
) -> String {
    json::success_stream(command, 256, |w| {
        w.object(|obj| {
            obj.field_str("schema", GIT_FETCH_JSON_SCHEMA);
            obj.field_bool("prune", args.prune);
            obj.field_bool("all", args.all);
            match &args.remote {
                Some(remote) => obj.field_str("remote", remote),
                None => obj.field_null("remote"),
            }
            obj.field_array("refspecs", |arr| {
                for spec in &args.refspecs {
                    arr.str(spec);
                }
            });
            obj.field_u64("imported_commits", imported.commits as u64);
            obj.field_array("parked_refs", |arr| {
                for r in &imported.parked_refs {
                    arr.str(&String::from_utf8_lossy(r));
                }
            });
        });
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn format_push_json(
    command: &str,
    dry_run: bool,
    up_to_date: bool,
    remote: &str,
    force_with_lease: bool,
    refspecs: &[String],
    exported_commits: usize,
) -> String {
    json::success_stream(command, 320, |w| {
        w.object(|obj| {
            obj.field_str("schema", GIT_PUSH_JSON_SCHEMA);
            obj.field_bool("dry_run", dry_run);
            obj.field_bool("up_to_date", up_to_date);
            obj.field_str("remote", remote);
            obj.field_bool("force_with_lease", force_with_lease);
            obj.field_array("refspecs", |arr| {
                for spec in refspecs {
                    arr.str(spec);
                }
            });
            obj.field_u64("exported_commits", exported_commits as u64);
        });
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn format_clone_json(
    command: &str,
    url: &str,
    root: &std::path::Path,
    branch: Option<&str>,
    depth: Option<u32>,
    filter: Option<&str>,
    sparse: bool,
    single_branch: bool,
    recursive: bool,
) -> String {
    json::success_stream(command, 384, |w| {
        w.object(|obj| {
            obj.field_str("schema", GIT_CLONE_JSON_SCHEMA);
            obj.field_str("url", url);
            obj.field_str("root", &root.to_string_lossy());
            match branch {
                Some(b) => obj.field_str("branch", b),
                None => obj.field_null("branch"),
            }
            match depth {
                Some(d) => obj.field_u64("depth", u64::from(d)),
                None => obj.field_null("depth"),
            }
            match filter {
                Some(f) => obj.field_str("filter", f),
                None => obj.field_null("filter"),
            }
            obj.field_bool("sparse", sparse);
            obj.field_bool("single_branch", single_branch);
            obj.field_bool("recursive", recursive);
            obj.field_bool("colocated", true);
        });
    })
}

pub(super) fn format_pull_json(
    command: &str,
    action: &str,
    dry_run: bool,
    remote: &str,
    branch: &str,
    upstream: &str,
    revision: Option<&str>,
) -> String {
    json::success_stream(command, 320, |w| {
        w.object(|obj| {
            obj.field_str("schema", GIT_PULL_JSON_SCHEMA);
            obj.field_str("action", action);
            obj.field_bool("dry_run", dry_run);
            obj.field_str("remote", remote);
            obj.field_str("branch", branch);
            obj.field_str("upstream", upstream);
            match revision {
                Some(rev) => obj.field_str("revision", rev),
                None => obj.field_null("revision"),
            }
        });
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn format_pull_stack_json(
    command: &str,
    action: &str,
    dry_run: bool,
    remote: &str,
    branch: Option<&str>,
    upstream: &str,
    revision: Option<&str>,
    stack_branches: &[String],
    rebased_count: usize,
    auto_resolved: &[Vec<u8>],
    pruned_branches: &[String],
    skipped_prune_branches: &[String],
) -> String {
    json::success_stream(command, 448, |w| {
        w.object(|obj| {
            obj.field_str("schema", GIT_PULL_JSON_SCHEMA);
            obj.field_str("action", action);
            obj.field_bool("dry_run", dry_run);
            obj.field_str("remote", remote);
            match branch {
                Some(b) => obj.field_str("branch", b),
                None => obj.field_null("branch"),
            }
            obj.field_str("upstream", upstream);
            match revision {
                Some(rev) => obj.field_str("revision", rev),
                None => obj.field_null("revision"),
            }
            obj.field_array("stack_branches", |arr| {
                for b in stack_branches {
                    arr.str(b);
                }
            });
            obj.field_u64("rebased_count", rebased_count as u64);
            obj.field_array("auto_resolved", |arr| {
                for p in auto_resolved {
                    arr.str(&String::from_utf8_lossy(p));
                }
            });
            obj.field_array("pruned_branches", |arr| {
                for b in pruned_branches {
                    arr.str(b);
                }
            });
            obj.field_array("skipped_prune_branches", |arr| {
                for b in skipped_prune_branches {
                    arr.str(b);
                }
            });
        });
    })
}

pub(super) fn format_remote_list_json(command: &str, remotes: &[RemoteEntry]) -> String {
    json::success_stream(command, 256, |w| {
        w.object(|obj| {
            obj.field_str("schema", GIT_REMOTE_JSON_SCHEMA);
            obj.field_str("action", "list");
            obj.field_array("remotes", |arr| {
                for r in remotes {
                    arr.object(|item| {
                        item.field_str("name", &r.name);
                        match &r.fetch_url {
                            Some(url) => item.field_str("fetch_url", url),
                            None => item.field_null("fetch_url"),
                        }
                        match &r.push_url {
                            Some(url) => item.field_str("push_url", url),
                            None => item.field_null("push_url"),
                        }
                    });
                }
            });
        });
    })
}

pub(super) fn format_remote_add_json(
    name: &str,
    url: &str,
    fetched: bool,
    imported_commits: usize,
) -> String {
    json::success_stream("git remote add", 256, |w| {
        w.object(|obj| {
            obj.field_str("schema", GIT_REMOTE_JSON_SCHEMA);
            obj.field_str("action", "add");
            obj.field_str("name", name);
            obj.field_str("url", url);
            obj.field_bool("fetched", fetched);
            obj.field_u64("imported_commits", imported_commits as u64);
        });
    })
}

pub(super) fn format_remote_remove_json(name: &str) -> String {
    json::success_stream("git remote remove", 192, |w| {
        w.object(|obj| {
            obj.field_str("schema", GIT_REMOTE_JSON_SCHEMA);
            obj.field_str("action", "remove");
            obj.field_str("name", name);
        });
    })
}

pub(super) fn format_remote_rename_json(old: &str, new: &str) -> String {
    json::success_stream("git remote rename", 192, |w| {
        w.object(|obj| {
            obj.field_str("schema", GIT_REMOTE_JSON_SCHEMA);
            obj.field_str("action", "rename");
            obj.field_str("old", old);
            obj.field_str("new", new);
        });
    })
}

pub(super) fn format_remote_set_url_json(name: &str, url: &str, push: bool) -> String {
    json::success_stream("git remote set-url", 256, |w| {
        w.object(|obj| {
            obj.field_str("schema", GIT_REMOTE_JSON_SCHEMA);
            obj.field_str("action", "set-url");
            obj.field_str("name", name);
            obj.field_str("url", url);
            obj.field_bool("push", push);
        });
    })
}

pub(super) fn format_remote_show_json(
    name: &str,
    fetch_url: Option<&str>,
    push_url: Option<&str>,
    output: &str,
) -> String {
    json::success_stream("git remote show", 384, |w| {
        w.object(|obj| {
            obj.field_str("schema", GIT_REMOTE_JSON_SCHEMA);
            obj.field_str("action", "show");
            obj.field_str("name", name);
            match fetch_url {
                Some(url) => obj.field_str("fetch_url", url),
                None => obj.field_null("fetch_url"),
            }
            match push_url {
                Some(url) => obj.field_str("push_url", url),
                None => obj.field_null("push_url"),
            }
            obj.field_str("output", output);
        });
    })
}
