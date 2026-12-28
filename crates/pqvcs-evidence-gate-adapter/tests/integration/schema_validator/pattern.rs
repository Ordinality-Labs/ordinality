//! Anchored ASCII regex subset (`^...$`) for Draft 2020-12 `pattern` validation.
//!
//! Supports literal ASCII bytes, positive character classes `[...]` with ranges,
//! and quantifiers (`+`, `*`, `?`, `{n}`, `{m,n}`, `{m,}`). Rejects unsupported
//! syntax loudly with an error instead of silently accepting invalid strings.

#[derive(Debug, Clone)]
struct PatternAtom {
    charset: [bool; 128],
    min: usize,
    max: Option<usize>,
}

#[derive(Debug, Clone)]
pub(super) struct AnchoredAsciiPattern {
    atoms: Vec<PatternAtom>,
}

impl AnchoredAsciiPattern {
    pub(super) fn parse(pattern: &str) -> Result<Self, String> {
        if !pattern.is_ascii() {
            return Err(format!("non-ASCII pattern is unsupported: '{pattern}'"));
        }
        let body = pattern
            .strip_prefix('^')
            .and_then(|s| s.strip_suffix('$'))
            .ok_or_else(|| format!("pattern must be anchored with '^' and '$': '{pattern}'"))?;
        let bytes = body.as_bytes();
        let (mut idx, mut atoms) = (0usize, Vec::new());

        while idx < bytes.len() {
            let b = bytes[idx];
            let charset = match b {
                b'[' => {
                    let (cs, next) = parse_char_class(bytes, idx, pattern)?;
                    idx = next;
                    cs
                }
                b'.' | b'|' | b'(' | b')' | b'\\' | b'^' | b'$' | b']' => {
                    return Err(format!(
                        "unsupported regex metacharacter '{}' in pattern '{pattern}'",
                        char::from(b)
                    ));
                }
                b'+' | b'*' | b'?' | b'{' | b'}' => {
                    return Err(format!(
                        "unexpected quantifier '{}' without preceding atom in pattern '{pattern}'",
                        char::from(b)
                    ));
                }
                _ => {
                    let mut cs = [false; 128];
                    cs[usize::from(b)] = true;
                    idx += 1;
                    cs
                }
            };
            let (min, max, next) = parse_quantifier(bytes, idx, pattern)?;
            idx = next;
            atoms.push(PatternAtom { charset, min, max });
        }
        Ok(Self { atoms })
    }

    pub(super) fn is_match(&self, input: &str) -> bool {
        if !input.is_ascii() {
            return false;
        }
        let bytes = input.as_bytes();
        let n = bytes.len();
        let mut reachable = vec![false; n + 1];
        reachable[0] = true;

        for atom in &self.atoms {
            let mut next = vec![false; n + 1];
            let mut any = false;
            for (start, &is_set) in reachable.iter().enumerate() {
                if !is_set {
                    continue;
                }
                if atom.min == 0 {
                    next[start] = true;
                    any = true;
                }
                let mut count = 0usize;
                while atom.max.is_none_or(|max| count < max) {
                    let pos = start + count;
                    if pos >= n || !atom.charset[usize::from(bytes[pos])] {
                        break;
                    }
                    count += 1;
                    if count >= atom.min {
                        next[start + count] = true;
                        any = true;
                    }
                }
            }
            if !any {
                return false;
            }
            reachable = next;
        }
        reachable[n]
    }
}

fn parse_char_class(bytes: &[u8], start: usize, pat: &str) -> Result<([bool; 128], usize), String> {
    let mut idx = start + 1;
    if idx >= bytes.len() {
        return Err(format!("unclosed character class in pattern '{pat}'"));
    }
    if bytes[idx] == b'^' {
        return Err(format!(
            "negated character class '[^...]' is unsupported in '{pat}'"
        ));
    }
    if bytes[idx] == b']' {
        return Err(format!("empty character class '[]' in pattern '{pat}'"));
    }

    let mut charset = [false; 128];
    let mut prev: Option<u8> = None;
    while idx < bytes.len() {
        match bytes[idx] {
            b']' => return Ok((charset, idx + 1)),
            b @ (b'\\' | b'[') => {
                return Err(format!(
                    "unsupported character '{}' inside character class in '{pat}'",
                    char::from(b)
                ));
            }
            b'-' if prev.is_some() && idx + 1 < bytes.len() && bytes[idx + 1] != b']' => {
                let lo = prev.take().unwrap();
                let hi = bytes[idx + 1];
                if matches!(hi, b'\\' | b'[') {
                    return Err(format!(
                        "unsupported range endpoint '{}' in '{pat}'",
                        char::from(hi)
                    ));
                }
                if lo > hi {
                    return Err(format!(
                        "inverted character range '{}-{}' in '{pat}'",
                        char::from(lo),
                        char::from(hi)
                    ));
                }
                for ch in lo..=hi {
                    charset[usize::from(ch)] = true;
                }
                idx += 2;
            }
            b => {
                charset[usize::from(b)] = true;
                prev = Some(b);
                idx += 1;
            }
        }
    }
    Err(format!("unclosed character class in pattern '{pat}'"))
}

fn parse_quantifier(
    bytes: &[u8],
    idx: usize,
    pat: &str,
) -> Result<(usize, Option<usize>, usize), String> {
    if idx >= bytes.len() {
        return Ok((1, Some(1), idx));
    }
    let (min, max, next) = match bytes[idx] {
        b'+' => (1, None, idx + 1),
        b'*' => (0, None, idx + 1),
        b'?' => (0, Some(1), idx + 1),
        b'{' => {
            let close = bytes[idx + 1..]
                .iter()
                .position(|&b| b == b'}')
                .map(|rel| idx + 1 + rel)
                .ok_or_else(|| format!("unclosed '{{' quantifier in '{pat}'"))?;
            let inner = std::str::from_utf8(&bytes[idx + 1..close])
                .map_err(|_| format!("invalid UTF-8 in quantifier in '{pat}'"))?;
            if let Some((min_s, max_s)) = inner.split_once(',') {
                let min_v = min_s
                    .parse::<usize>()
                    .map_err(|_| format!("invalid quantifier '{{{inner}}}' in '{pat}'"))?;
                if max_s.is_empty() {
                    (min_v, None, close + 1)
                } else {
                    let max_v = max_s
                        .parse::<usize>()
                        .map_err(|_| format!("invalid quantifier '{{{inner}}}' in '{pat}'"))?;
                    if min_v > max_v {
                        return Err(format!("quantifier min > max '{{{inner}}}' in '{pat}'"));
                    }
                    (min_v, Some(max_v), close + 1)
                }
            } else {
                let exact = inner
                    .parse::<usize>()
                    .map_err(|_| format!("invalid quantifier '{{{inner}}}' in '{pat}'"))?;
                (exact, Some(exact), close + 1)
            }
        }
        _ => return Ok((1, Some(1), idx)),
    };
    if next < bytes.len() && matches!(bytes[next], b'?' | b'+' | b'*' | b'{') {
        return Err(format!("unsupported chained/lazy quantifier in '{pat}'"));
    }
    Ok((min, max, next))
}
