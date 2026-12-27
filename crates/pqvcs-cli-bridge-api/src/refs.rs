//! Pure Git reference naming, parked-branch encoding, and trunk-exclusion
//! helpers shared across CLI command crates without depending on `pqvcs-cli-git`.

/// Maximum size in bytes of `.ord/git/export-pending`.
pub const MAX_EXPORT_MARKER_BYTES: usize = 64 * 1024;

/// Maximum size in bytes of a Git config file read by the bridge.
pub const MAX_GIT_CONFIG_BYTES: usize = 256 * 1024;

/// Relative path of the pending Git export marker under `.ord/`.
pub const EXPORT_PENDING_MARKER: &str = "git/export-pending";

/// Validates a full Git reference name according to `git-check-ref-format(1)`.
pub fn valid_ref_name(name: &[u8]) -> bool {
    if name.is_empty()
        || name == b"@"
        || !name.contains(&b'/')
        || name.first() == Some(&b'-')
        || name.first() == Some(&b'/')
        || name.last() == Some(&b'/')
        || name.last() == Some(&b'.')
        || name.windows(2).any(|w| w == b".." || w == b"@{")
    {
        return false;
    }
    for &b in name {
        if b < 0x20
            || b == 0x7f
            || matches!(b, b' ' | b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        {
            return false;
        }
    }
    for component in name.split(|&b| b == b'/') {
        if component.is_empty() || component.first() == Some(&b'.') || component.ends_with(b".lock")
        {
            return false;
        }
    }
    true
}

/// Percent-encodes `%` and `/` in a parked branch segment so every newly
/// created parked ref has exactly two path components under `refs/ord/parked/`.
fn encode_parked_branch(branch: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(branch.len());
    for &byte in branch {
        match byte {
            b'%' => out.extend_from_slice(b"%25"),
            b'/' => out.extend_from_slice(b"%2F"),
            _ => out.push(byte),
        }
    }
    out
}

/// Strictly decodes uppercase `%25` and `%2F` in a single-segment parked
/// branch component. Rejects empty segments, raw `/`, and malformed escapes.
fn decode_parked_branch(encoded: &[u8]) -> Option<Vec<u8>> {
    if encoded.is_empty() || encoded.contains(&b'/') {
        return None;
    }
    let mut out = Vec::with_capacity(encoded.len());
    let mut rest = encoded;
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'%' {
            let (code, after) = tail.split_at_checked(2)?;
            match code {
                b"25" => out.push(b'%'),
                b"2F" => out.push(b'/'),
                _ => return None,
            }
            rest = after;
        } else {
            out.push(byte);
            rest = tail;
        }
    }
    Some(out)
}

fn parked_ref_for(base: &[u8], number: &[u8]) -> Vec<u8> {
    let encoded = encode_parked_branch(base);
    [b"refs/ord/parked/", encoded.as_slice(), b"/", number].concat()
}

fn parse_parked_ref(name: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let parked = name.strip_prefix(b"refs/ord/parked/")?;
    let slash = parked.iter().rposition(|&b| b == b'/')?;
    let encoded_branch = parked.get(..slash)?;
    let number = parked.get(slash.saturating_add(1)..)?;
    if number.is_empty() || !number.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let branch = decode_parked_branch(encoded_branch)?;
    Some((branch, number))
}

fn parked_parts(branch: &[u8]) -> Option<(&[u8], &[u8])> {
    let parked = branch.strip_prefix(b"parked:")?;
    let mut parts = parked.rsplitn(2, |&byte| byte == b':');
    let number = parts.next()?;
    let name = parts.next()?;
    if name.is_empty() || number.is_empty() || !number.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some((name, number))
}

/// The View branch for a Managed_Ref, or `None` when the ref is not managed.
pub fn branch_for_ref(name: &[u8]) -> Option<Vec<u8>> {
    if let Some(branch) = name.strip_prefix(b"refs/heads/") {
        return (!branch.is_empty()).then(|| branch.to_vec());
    }
    let (branch, number) = parse_parked_ref(name)?;
    Some([b"parked:", branch.as_slice(), b":", number].concat())
}

/// The Managed_Ref for a View branch. A well-formed Parked_Branch is exported
/// under `refs/ord/parked/`; every other branch is a head ref.
pub fn ref_for_branch(branch: &[u8]) -> Vec<u8> {
    if let Some((name, number)) = parked_parts(branch) {
        return parked_ref_for(name, number);
    }
    [b"refs/heads/", branch].concat()
}

/// The base branch name of a well-formed Parked_Branch `parked:<branch>:<n>`,
/// or `None` when `branch` is not a parked branch.
pub fn base_for_parked_branch(branch: &[u8]) -> Option<&[u8]> {
    parked_parts(branch).map(|(base, _)| base)
}

/// The percent-encoded Git ref name for a well-formed Parked_Branch
/// `parked:<branch>:<n>`, or `None` when `branch` is not a well-formed
/// Parked_Branch.
pub fn parked_ref_for_branch(branch: &[u8]) -> Option<Vec<u8>> {
    let (base, number) = parked_parts(branch)?;
    Some(parked_ref_for(base, number))
}

/// Returns whether `branch` should be excluded as a trunk branch when
/// collecting stack branches.
pub fn is_excluded_trunk(branch: &str, remote_trunk: Option<&str>) -> bool {
    match remote_trunk {
        Some(trunk) => branch == trunk,
        None => matches!(branch, "main" | "master"),
    }
}
