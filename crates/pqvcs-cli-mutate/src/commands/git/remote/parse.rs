//! Cached remote-list construction and `git remote show` URL parsing helpers.

use std::collections::BTreeMap;

use crate::git::binary::Git;
use crate::git::config::GitConfig;

use super::RemoteEntry;

/// Builds sorted [`RemoteEntry`] items directly from cached [`GitConfig`] when
/// neither URL rewrites (`url.<base>.insteadOf` / `pushInsteadOf`) nor legacy
/// `<common_dir>/remotes` or `<common_dir>/branches` directories are present.
///
/// Returns `None` when the caller should fall back to `git remote -v`.
pub(super) fn remotes_from_config(git: &Git, cfg: &GitConfig) -> Option<Vec<RemoteEntry>> {
    if cfg.has_url_rewrites
        || git.common_dir().join("remotes").exists()
        || git.common_dir().join("branches").exists()
    {
        return None;
    }

    let mut map: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
    for name in cfg.remote_fetches.keys() {
        let key = String::from_utf8_lossy(name).into_owned();
        map.entry(key).or_insert((None, None));
    }
    for (name, url) in &cfg.remote_urls {
        let key = String::from_utf8_lossy(name).into_owned();
        let url = String::from_utf8_lossy(url).into_owned();
        map.entry(key).or_insert((None, None)).0 = Some(url);
    }
    for (name, url) in &cfg.remote_push_urls {
        let key = String::from_utf8_lossy(name).into_owned();
        let url = String::from_utf8_lossy(url).into_owned();
        map.entry(key).or_insert((None, None)).1 = Some(url);
    }

    Some(
        map.into_iter()
            .map(|(name, (fetch_url, push_url))| {
                let push_url = push_url.or_else(|| fetch_url.clone());
                RemoteEntry {
                    name,
                    fetch_url,
                    push_url,
                }
            })
            .collect(),
    )
}

/// Parses `Fetch URL:` and `Push  URL:` lines from the `LC_ALL=C` output of
/// `git remote show [-n] <name>`, keeping the last non-empty value for each.
pub(super) fn parse_show_remote_urls(text: &str) -> (Option<&str>, Option<&str>) {
    let mut fetch_url = None;
    let mut push_url = None;
    for line in text.lines() {
        if let Some(url) = line.strip_prefix("  Fetch URL: ") {
            let trimmed = url.trim();
            if !trimmed.is_empty() {
                fetch_url = Some(trimmed);
            }
        } else if let Some(url) = line.strip_prefix("  Push  URL: ") {
            let trimmed = url.trim();
            if !trimmed.is_empty() {
                push_url = Some(trimmed);
            }
        }
    }
    (fetch_url, push_url)
}
