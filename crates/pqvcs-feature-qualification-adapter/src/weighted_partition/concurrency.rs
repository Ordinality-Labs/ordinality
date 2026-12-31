use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Resolved nextest concurrency constraints for a single test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TestConcurrency {
    pub(crate) threads_required: usize,
    pub(crate) test_group: Option<String>,
    pub(crate) group_max_threads: Option<usize>,
}

impl Default for TestConcurrency {
    fn default() -> Self {
        Self {
            threads_required: 1,
            test_group: None,
            group_max_threads: None,
        }
    }
}

/// Parsed `threads-required` and `[test-groups]` `max-threads` rules from
/// `.config/nextest.toml` for a target profile (including inherited profiles).
#[derive(Debug, Clone, Default)]
pub(crate) struct NextestConcurrencyConfig {
    test_groups: BTreeMap<String, usize>,
    overrides: Vec<ConcurrencyOverride>,
}

#[derive(Debug, Clone)]
struct ConcurrencyOverride {
    filter: FilterExpr,
    threads_required: Option<usize>,
    test_group: Option<String>,
}

#[derive(Debug, Default)]
struct RawProfile {
    inherits: Option<String>,
    overrides: Vec<RawOverride>,
}

#[derive(Debug, Default)]
struct RawOverride {
    filter: Option<String>,
    threads_required: Option<usize>,
    test_group: Option<String>,
}

impl NextestConcurrencyConfig {
    /// Load concurrency rules for `profile` from a nextest TOML config file.
    /// Missing or unreadable files return an empty config.
    pub(crate) fn load_optional(path: &Path, profile: &str) -> Self {
        match fs::read_to_string(path) {
            Ok(raw) => Self::parse_toml(&raw, profile),
            Err(_) => Self::default(),
        }
    }

    /// Parse `[test-groups]` and `[[profile.<name>.overrides]]` from TOML text.
    pub(crate) fn parse_toml(raw: &str, profile: &str) -> Self {
        let mut test_groups: BTreeMap<String, usize> = BTreeMap::new();
        let mut profiles: BTreeMap<String, RawProfile> = BTreeMap::new();

        enum Section {
            None,
            TestGroups,
            Profile(String),
            ProfileOverride,
        }

        let mut section = Section::None;
        let mut pending_override: Option<(String, RawOverride)> = None;

        let flush_override =
            |pending: &mut Option<(String, RawOverride)>,
             profiles: &mut BTreeMap<String, RawProfile>| {
                if let Some((prof_name, ov)) = pending.take()
                    && (ov.threads_required.is_some() || ov.test_group.is_some())
                {
                    profiles.entry(prof_name).or_default().overrides.push(ov);
                }
            };

        for raw_line in raw.lines() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with("[[") && line.ends_with("]]") {
                flush_override(&mut pending_override, &mut profiles);
                let header = line[2..line.len() - 2].trim();
                if let Some(rest) = header.strip_prefix("profile.")
                    && let Some(prof_name) = rest.strip_suffix(".overrides")
                    && !prof_name.is_empty()
                {
                    pending_override = Some((prof_name.to_owned(), RawOverride::default()));
                    section = Section::ProfileOverride;
                } else {
                    section = Section::None;
                }
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                flush_override(&mut pending_override, &mut profiles);
                let header = line[1..line.len() - 1].trim();
                if header == "test-groups" {
                    section = Section::TestGroups;
                } else if let Some(prof_name) = header.strip_prefix("profile.")
                    && !prof_name.contains('.')
                    && !prof_name.is_empty()
                {
                    section = Section::Profile(prof_name.to_owned());
                } else {
                    section = Section::None;
                }
                continue;
            }

            let Some((key, val)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let val = val.trim();

            match &section {
                Section::None => {}
                Section::TestGroups => {
                    if !key.is_empty()
                        && let Some(limit) = parse_inline_max_threads(val)
                    {
                        test_groups.insert(key.to_owned(), limit.max(1));
                    }
                }
                Section::Profile(prof_name) => {
                    if key == "inherits"
                        && let Some(parent) = parse_toml_string(val)
                    {
                        profiles.entry(prof_name.clone()).or_default().inherits = Some(parent);
                    }
                }
                Section::ProfileOverride => {
                    if let Some((_, ov)) = pending_override.as_mut() {
                        match key {
                            "filter" => {
                                ov.filter = parse_toml_string(val);
                            }
                            "threads-required" => {
                                if let Ok(n) = val.parse::<usize>()
                                    && n >= 1
                                {
                                    ov.threads_required = Some(n);
                                }
                            }
                            "test-group" => {
                                ov.test_group = parse_toml_string(val);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        flush_override(&mut pending_override, &mut profiles);

        // Walk inheritance chain (child profile first, then parent, down to `default`).
        let mut chain: Vec<String> = Vec::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut current = Some(profile.to_owned());
        while let Some(name) = current {
            if !visited.insert(name.clone()) {
                break;
            }
            chain.push(name.clone());
            let next = profiles
                .get(&name)
                .and_then(|p| p.inherits.clone())
                .or_else(|| {
                    if name == "default" {
                        None
                    } else {
                        Some("default".to_owned())
                    }
                });
            current = next;
        }

        let mut overrides = Vec::new();
        for prof_name in chain {
            if let Some(raw_prof) = profiles.get(&prof_name) {
                for ov in &raw_prof.overrides {
                    if let Some(filter_str) = ov.filter.as_deref()
                        && let Some(filter) = FilterExpr::parse(filter_str)
                    {
                        overrides.push(ConcurrencyOverride {
                            filter,
                            threads_required: ov.threads_required,
                            test_group: ov.test_group.clone(),
                        });
                    }
                }
            }
        }

        Self {
            test_groups,
            overrides,
        }
    }

    pub(crate) fn test_groups(&self) -> &BTreeMap<String, usize> {
        &self.test_groups
    }

    /// Resolve effective concurrency rules for a canonical test
    /// `(package, binary, selector)`. First matching override wins per field.
    pub(crate) fn resolve(&self, package: &str, binary: &str, selector: &str) -> TestConcurrency {
        let mut threads_required: Option<usize> = None;
        let mut test_group: Option<String> = None;
        let mut group_max_threads: Option<usize> = None;

        for ov in &self.overrides {
            if threads_required.is_some() && test_group.is_some() {
                break;
            }
            let needs_threads = threads_required.is_none() && ov.threads_required.is_some();
            let needs_group = test_group.is_none() && ov.test_group.is_some();
            if !needs_threads && !needs_group {
                continue;
            }
            if !ov.filter.matches(package, binary, selector) {
                continue;
            }
            if needs_threads {
                threads_required = ov.threads_required;
            }
            if needs_group
                && let Some(group_name) = ov.test_group.as_ref()
                && let Some(&limit) = self.test_groups.get(group_name)
            {
                test_group = Some(group_name.clone());
                group_max_threads = Some(limit.max(1));
            }
        }

        TestConcurrency {
            threads_required: threads_required.unwrap_or(1).max(1),
            test_group,
            group_max_threads,
        }
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '\'' => in_single = true,
                '"' => in_double = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn parse_toml_string(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return Some(s[1..s.len() - 1].to_owned());
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let mut out = String::with_capacity(s.len() - 2);
        let mut chars = s[1..s.len() - 1].chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                let next = chars.next()?;
                match next {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    other => out.push(other),
                }
            } else {
                out.push(ch);
            }
        }
        return Some(out);
    }
    None
}

fn parse_inline_max_threads(raw: &str) -> Option<usize> {
    let inner = raw.trim().strip_prefix('{')?.strip_suffix('}')?;
    for part in inner.split(',') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        if k.trim() == "max-threads" {
            let n = v.trim().parse::<usize>().ok()?;
            if n >= 1 {
                return Some(n);
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
enum FilterExpr {
    And(Box<Self>, Box<Self>),
    Or(Box<Self>, Box<Self>),
    Package(Matcher),
    Binary(Matcher),
    Test(Matcher),
}

#[derive(Debug, Clone)]
enum Matcher {
    Exact(String),
    Regex(SimpleRegex),
}

impl Matcher {
    fn matches(&self, value: &str) -> bool {
        match self {
            Self::Exact(expected) => value == expected,
            Self::Regex(re) => re.is_match(value),
        }
    }
}

impl FilterExpr {
    fn parse(input: &str) -> Option<Self> {
        let mut parser = FilterParser::new(input);
        let expr = parser.parse_or()?;
        parser.skip_ws();
        if parser.is_eof() {
            Some(expr)
        } else {
            None
        }
    }

    fn matches(&self, package: &str, binary: &str, selector: &str) -> bool {
        match self {
            Self::And(lhs, rhs) => {
                lhs.matches(package, binary, selector) && rhs.matches(package, binary, selector)
            }
            Self::Or(lhs, rhs) => {
                lhs.matches(package, binary, selector) || rhs.matches(package, binary, selector)
            }
            Self::Package(m) => m.matches(package),
            Self::Binary(m) => m.matches(binary),
            Self::Test(m) => m.matches(selector),
        }
    }
}

struct FilterParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> FilterParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn consume_char(&mut self, expected: char) -> bool {
        self.skip_ws();
        if self.rest().starts_with(expected) {
            self.pos += expected.len_utf8();
            true
        } else {
            false
        }
    }

    fn parse_or(&mut self) -> Option<FilterExpr> {
        let mut lhs = self.parse_and()?;
        while self.consume_char('|') {
            let rhs = self.parse_and()?;
            lhs = FilterExpr::Or(Box::new(lhs), Box::new(rhs));
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<FilterExpr> {
        let mut lhs = self.parse_atom()?;
        while self.consume_char('&') {
            let rhs = self.parse_atom()?;
            lhs = FilterExpr::And(Box::new(lhs), Box::new(rhs));
        }
        Some(lhs)
    }

    fn parse_atom(&mut self) -> Option<FilterExpr> {
        self.skip_ws();
        if self.consume_char('(') {
            let inner = self.parse_or()?;
            if !self.consume_char(')') {
                return None;
            }
            return Some(inner);
        }

        let start = self.pos;
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        let ident = &self.src[start..self.pos];
        if !self.consume_char('(') {
            return None;
        }
        let matcher = self.parse_matcher()?;
        if !self.consume_char(')') {
            return None;
        }
        match ident {
            "package" => Some(FilterExpr::Package(matcher)),
            "binary" => Some(FilterExpr::Binary(matcher)),
            "test" => Some(FilterExpr::Test(matcher)),
            _ => None,
        }
    }

    fn parse_matcher(&mut self) -> Option<Matcher> {
        self.skip_ws();
        if self.rest().starts_with('=') {
            self.pos += 1;
            let mut value = String::new();
            let mut escaped = false;
            while let Some(ch) = self.rest().chars().next() {
                if escaped {
                    value.push(ch);
                    self.pos += ch.len_utf8();
                    escaped = false;
                } else if ch == '\\' {
                    self.pos += 1;
                    escaped = true;
                } else if ch == ')' {
                    break;
                } else {
                    value.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
            Some(Matcher::Exact(value))
        } else if self.rest().starts_with('/') {
            self.pos += 1;
            let mut pattern = String::new();
            let mut escaped = false;
            let mut closed = false;
            while let Some(ch) = self.rest().chars().next() {
                self.pos += ch.len_utf8();
                if escaped {
                    if ch != '/' {
                        pattern.push('\\');
                    }
                    pattern.push(ch);
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '/' {
                    closed = true;
                    break;
                } else {
                    pattern.push(ch);
                }
            }
            if !closed {
                return None;
            }
            Some(Matcher::Regex(SimpleRegex::parse(&pattern)?))
        } else {
            None
        }
    }
}

/// Minimal backtracking regex engine supporting `^`, `$`, `(a|b)`, literals,
/// `.`, `?`, `*`, `+`, and `\` escapes — sufficient for `.config/nextest.toml`.
#[derive(Debug, Clone)]
struct SimpleRegex {
    anchored_start: bool,
    anchored_end: bool,
    root: RegexAlt,
}

#[derive(Debug, Clone)]
struct RegexAlt(Vec<RegexSeq>);

#[derive(Debug, Clone)]
struct RegexSeq(Vec<RegexTerm>);

#[derive(Debug, Clone)]
struct RegexTerm {
    atom: RegexAtom,
    quant: Quantifier,
}

#[derive(Debug, Clone)]
enum RegexAtom {
    Lit(char),
    Any,
    Group(RegexAlt),
}

#[derive(Debug, Clone, Copy)]
enum Quantifier {
    One,
    ZeroOrOne,
    ZeroOrMore,
    OneOrMore,
}

impl SimpleRegex {
    fn parse(raw: &str) -> Option<Self> {
        let mut pat = raw;
        let anchored_start = if let Some(rest) = pat.strip_prefix('^') {
            pat = rest;
            true
        } else {
            false
        };
        let anchored_end = if let Some(rest) = pat.strip_suffix('$')
            && !rest.ends_with('\\')
        {
            pat = rest;
            true
        } else {
            false
        };
        let chars: Vec<char> = pat.chars().collect();
        let mut pos = 0usize;
        let root = parse_regex_alt(&chars, &mut pos)?;
        if pos != chars.len() {
            return None;
        }
        Some(Self {
            anchored_start,
            anchored_end,
            root,
        })
    }

    fn is_match(&self, text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        let start_limit = if self.anchored_start { 0 } else { chars.len() };
        for start in 0..=start_limit {
            let ends = match_alt(&self.root, &chars, start);
            if self.anchored_end {
                if ends.contains(&chars.len()) {
                    return true;
                }
            } else if !ends.is_empty() {
                return true;
            }
        }
        false
    }
}

fn parse_regex_alt(chars: &[char], pos: &mut usize) -> Option<RegexAlt> {
    let mut branches = vec![parse_regex_seq(chars, pos)?];
    while *pos < chars.len() && chars[*pos] == '|' {
        *pos += 1;
        branches.push(parse_regex_seq(chars, pos)?);
    }
    Some(RegexAlt(branches))
}

fn parse_regex_seq(chars: &[char], pos: &mut usize) -> Option<RegexSeq> {
    let mut terms = Vec::new();
    while *pos < chars.len() {
        let ch = chars[*pos];
        if ch == '|' || ch == ')' {
            break;
        }
        let atom = match ch {
            '(' => {
                *pos += 1;
                let inner = parse_regex_alt(chars, pos)?;
                if *pos >= chars.len() || chars[*pos] != ')' {
                    return None;
                }
                *pos += 1;
                RegexAtom::Group(inner)
            }
            '.' => {
                *pos += 1;
                RegexAtom::Any
            }
            '\\' => {
                *pos += 1;
                if *pos >= chars.len() {
                    return None;
                }
                let escaped = chars[*pos];
                *pos += 1;
                RegexAtom::Lit(escaped)
            }
            _ => {
                *pos += 1;
                RegexAtom::Lit(ch)
            }
        };
        let quant = if *pos < chars.len() {
            match chars[*pos] {
                '?' => {
                    *pos += 1;
                    Quantifier::ZeroOrOne
                }
                '*' => {
                    *pos += 1;
                    Quantifier::ZeroOrMore
                }
                '+' => {
                    *pos += 1;
                    Quantifier::OneOrMore
                }
                _ => Quantifier::One,
            }
        } else {
            Quantifier::One
        };
        terms.push(RegexTerm { atom, quant });
    }
    Some(RegexSeq(terms))
}

fn match_alt(alt: &RegexAlt, chars: &[char], pos: usize) -> Vec<usize> {
    let mut out = Vec::new();
    for seq in &alt.0 {
        for end in match_seq(seq, chars, pos) {
            if !out.contains(&end) {
                out.push(end);
            }
        }
    }
    out
}

fn match_seq(seq: &RegexSeq, chars: &[char], pos: usize) -> Vec<usize> {
    let mut positions = vec![pos];
    for term in &seq.0 {
        let mut next = Vec::new();
        for p in positions {
            for end in match_term(term, chars, p) {
                if !next.contains(&end) {
                    next.push(end);
                }
            }
        }
        if next.is_empty() {
            return next;
        }
        positions = next;
    }
    positions
}

fn match_atom(atom: &RegexAtom, chars: &[char], pos: usize) -> Vec<usize> {
    match atom {
        RegexAtom::Lit(expected) => {
            if pos < chars.len() && chars[pos] == *expected {
                vec![pos + 1]
            } else {
                Vec::new()
            }
        }
        RegexAtom::Any => {
            if pos < chars.len() {
                vec![pos + 1]
            } else {
                Vec::new()
            }
        }
        RegexAtom::Group(alt) => match_alt(alt, chars, pos),
    }
}

fn match_term(term: &RegexTerm, chars: &[char], pos: usize) -> Vec<usize> {
    match term.quant {
        Quantifier::One => match_atom(&term.atom, chars, pos),
        Quantifier::ZeroOrOne => {
            let mut out = match_atom(&term.atom, chars, pos);
            if !out.contains(&pos) {
                out.push(pos);
            }
            out
        }
        Quantifier::ZeroOrMore | Quantifier::OneOrMore => {
            let mut visited = Vec::new();
            let mut frontier = match term.quant {
                Quantifier::ZeroOrMore => {
                    visited.push(pos);
                    vec![pos]
                }
                Quantifier::OneOrMore => {
                    let first = match_atom(&term.atom, chars, pos);
                    for &p in &first {
                        if !visited.contains(&p) {
                            visited.push(p);
                        }
                    }
                    first
                }
                _ => unreachable!(),
            };
            while let Some(curr) = frontier.pop() {
                for next in match_atom(&term.atom, chars, curr) {
                    if !visited.contains(&next) {
                        visited.push(next);
                        frontier.push(next);
                    }
                }
            }
            visited
        }
    }
}
