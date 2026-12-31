//! Integration tests for top-level `ord context`.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

/// Minimal strict RFC 8259 JSON value for validating `ord context --json`.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum JsonVal {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub(super) fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            Self::Obj(m) => Some(m),
            _ => None,
        }
    }

    pub(super) fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Arr(a) => Some(a),
            _ => None,
        }
    }

    pub(super) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(super) fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Num(n) => Some(*n),
            _ => None,
        }
    }

    pub(super) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(super) fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_obj().and_then(|m| m.get(key))
    }
}

pub(super) struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    pub(super) fn parse(input: &'a str) -> Result<JsonVal, String> {
        let mut p = Self {
            bytes: input.as_bytes(),
            pos: 0,
        };
        p.skip_ws();
        let val = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing bytes at {}", p.pos));
        }
        Ok(val)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos = self.pos.saturating_add(1);
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos = self.pos.saturating_add(1);
        }
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_obj(),
            Some(b'[') => self.parse_arr(),
            Some(b'"') => self.parse_str().map(JsonVal::Str),
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(JsonVal::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(JsonVal::Bool(false))
            }
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(JsonVal::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.parse_num(),
            other => Err(format!("unexpected byte {other:?} at {}", self.pos)),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), String> {
        for &b in expected {
            if self.bump() != Some(b) {
                return Err(format!("expected {b} at {}", self.pos));
            }
        }
        Ok(())
    }

    fn parse_obj(&mut self) -> Result<JsonVal, String> {
        self.expect_bytes(b"{")?;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_str()?;
            self.skip_ws();
            self.expect_bytes(b":")?;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JsonVal::Obj(map)),
                other => {
                    return Err(format!(
                        "expected ',' or '}}' at {}, got {other:?}",
                        self.pos
                    ))
                }
            }
        }
    }

    fn parse_arr(&mut self) -> Result<JsonVal, String> {
        self.expect_bytes(b"[")?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(JsonVal::Arr(items)),
                other => {
                    return Err(format!(
                        "expected ',' or ']' at {}, got {other:?}",
                        self.pos
                    ))
                }
            }
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.expect_bytes(b"\"")?;
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(out),
                b'\\' => match self.bump() {
                    Some(b'"') => out.push('"'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'/') => out.push('/'),
                    Some(b'b') => out.push('\u{0008}'),
                    Some(b'f') => out.push('\u{000c}'),
                    Some(b'n') => out.push('\n'),
                    Some(b'r') => out.push('\r'),
                    Some(b't') => out.push('\t'),
                    Some(b'u') => {
                        let mut hex_buf = [0u8; 4];
                        for slot in &mut hex_buf {
                            *slot = self.bump().ok_or_else(|| "truncated \\u".to_owned())?;
                        }
                        let hex_str =
                            std::str::from_utf8(&hex_buf).map_err(|_| "non-utf8 \\u".to_owned())?;
                        let code = u32::from_str_radix(hex_str, 16)
                            .map_err(|_| format!("invalid \\u{hex_str}"))?;
                        let ch = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
                        out.push(ch);
                    }
                    other => return Err(format!("invalid escape {other:?}")),
                },
                byte if byte < 0x80 => out.push(char::from(byte)),
                first => {
                    let start = self.pos.saturating_sub(1);
                    let width = if first & 0xe0 == 0xc0 {
                        2
                    } else if first & 0xf0 == 0xe0 {
                        3
                    } else if first & 0xf8 == 0xf0 {
                        4
                    } else {
                        return Err(format!("invalid utf8 lead byte {first:#x}"));
                    };
                    let end = start.saturating_add(width);
                    let slice = self
                        .bytes
                        .get(start..end)
                        .ok_or_else(|| "truncated utf8".to_owned())?;
                    let s = std::str::from_utf8(slice).map_err(|_| "invalid utf8".to_owned())?;
                    out.push_str(s);
                    self.pos = end;
                }
            }
        }
        Err("unterminated string".to_owned())
    }

    fn parse_num(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.bump();
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.bump();
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| "invalid number slice".to_owned())?;
        let s = std::str::from_utf8(slice).map_err(|_| "invalid number utf8".to_owned())?;
        let n = s
            .parse::<i64>()
            .map_err(|_| format!("invalid number {s}"))?;
        Ok(JsonVal::Num(n))
    }
}

fn snapshot_dir_bytes(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

#[test]
fn context_json_returns_all_six_sections_and_budget_metadata() {
    let ord = OrdHarness::shared("context-all-sections");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("base.txt"), b"alpha\nbeta\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial commit"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    let branch = ord.run_in_process(["branch", "create", "feat-ctx"]);
    assert_eq!(branch.status.code(), Some(0), "{}", stderr(&branch));

    // Unsaved working-copy edits: modify base.txt, add added.txt.
    fs::write(ord.work().join("base.txt"), b"alpha\nbeta updated\ngamma\n").unwrap();
    fs::write(ord.work().join("added.txt"), b"new file\n").unwrap();

    let out = ord.run_in_process(["context", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(out.stderr.is_empty(), "unexpected stderr: {}", stderr(&out));

    let raw = stdout(&out);
    let parsed = JsonParser::parse(&raw).unwrap_or_else(|e| panic!("invalid JSON ({e}): {raw}"));
    assert_eq!(
        parsed.get("schema").and_then(JsonVal::as_str),
        Some("ordinality.cli.v1")
    );
    assert_eq!(
        parsed.get("command").and_then(JsonVal::as_str),
        Some("context")
    );
    assert_eq!(parsed.get("ok").and_then(JsonVal::as_bool), Some(true));

    let data = parsed.get("data").expect("data object");
    let identity = data.get("identity").expect("identity section");
    assert_eq!(
        identity.get("workspace").and_then(JsonVal::as_str),
        Some("default")
    );
    assert_eq!(
        identity.get("git_colocated").and_then(JsonVal::as_bool),
        Some(false)
    );

    for section in [
        "status",
        "diffstat",
        "branches",
        "log",
        "agent",
        "workspaces",
    ] {
        assert!(
            data.get(section).is_some(),
            "missing section `{section}` in: {raw}"
        );
    }

    // Diffstat includes line counts and never includes unified patch hunks.
    let diffstat = data.get("diffstat").expect("diffstat");
    let files = diffstat
        .get("files")
        .and_then(JsonVal::as_arr)
        .expect("diffstat.files");
    assert_eq!(files.len(), 2, "expected 2 changed files: {raw}");
    for file in files {
        assert!(
            file.get("patch").is_none(),
            "diffstat must not include unified patch hunks: {raw}"
        );
    }
    let summary = diffstat.get("summary").expect("diffstat.summary");
    assert_eq!(
        summary.get("files_changed").and_then(JsonVal::as_i64),
        Some(2)
    );

    // Budget metadata accurately reflects serialized length.
    let budget = data.get("budget").expect("budget");
    assert_eq!(
        budget.get("max_bytes").and_then(JsonVal::as_i64),
        Some(65_536)
    );
    assert_eq!(
        budget.get("used_bytes").and_then(JsonVal::as_i64),
        i64::try_from(raw.len()).ok()
    );
    assert_eq!(
        budget.get("truncated").and_then(JsonVal::as_bool),
        Some(false)
    );

    // Human-readable output succeeds with no ANSI escape sequences when piped.
    let human = ord.run_in_process(["context"]);
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    assert!(
        !human.stdout.contains(&0x1b),
        "piped context must have no ANSI"
    );
    let human_text = stdout(&human);
    assert!(human_text.contains("context:"), "{human_text}");
    assert!(human_text.contains("diffstat:"), "{human_text}");
}

#[test]
fn context_max_bytes_truncates_deterministically_within_budget() {
    let ord = OrdHarness::shared("context-budget-cap");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Create 160 files so full JSON comfortably exceeds 4096 bytes.
    for i in 0..160usize {
        fs::write(
            ord.work().join(format!("module_{i:03}_source_file.rs")),
            format!("pub fn f_{i}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }

    let out = ord.run_in_process(["context", "--json", "--max-bytes", "4096"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    let raw = stdout(&out);
    assert!(
        raw.len() <= 4096,
        "expected JSON <= 4096 bytes, got {} bytes",
        raw.len()
    );

    let parsed = JsonParser::parse(&raw).unwrap_or_else(|e| panic!("invalid JSON ({e}): {raw}"));
    assert_eq!(parsed.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(
        parsed.get("command").and_then(JsonVal::as_str),
        Some("context")
    );

    let data = parsed.get("data").expect("data");
    assert!(data.get("identity").is_some(), "identity must be preserved");

    let budget = data.get("budget").expect("budget");
    assert_eq!(
        budget.get("max_bytes").and_then(JsonVal::as_i64),
        Some(4096)
    );
    assert_eq!(
        budget.get("used_bytes").and_then(JsonVal::as_i64),
        i64::try_from(raw.len()).ok()
    );
    assert_eq!(
        budget.get("truncated").and_then(JsonVal::as_bool),
        Some(true)
    );

    // Omitted counts must accurately account for omitted entries.
    let omitted_counts = budget
        .get("omitted_counts")
        .and_then(JsonVal::as_obj)
        .expect("omitted_counts object");
    let total_omitted: i64 = omitted_counts
        .values()
        .filter_map(JsonVal::as_i64)
        .fold(0i64, i64::saturating_add);
    assert!(
        total_omitted > 0,
        "expected positive omitted_counts when truncated: {raw}"
    );
    if let Some(status) = data.get("status") {
        let emitted_changes = status
            .get("changes")
            .and_then(JsonVal::as_arr)
            .map_or(0usize, <[JsonVal]>::len);
        let omitted_changes = omitted_counts
            .get("changes")
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        assert_eq!(
            i64::try_from(emitted_changes)
                .unwrap()
                .saturating_add(omitted_changes),
            160,
            "emitted ({emitted_changes}) + omitted ({omitted_changes}) must equal 160: {raw}"
        );
    }

    let drill_down = budget
        .get("drill_down")
        .and_then(JsonVal::as_arr)
        .expect("drill_down array");
    assert!(
        !drill_down.is_empty(),
        "expected drill_down recovery hints when truncated: {raw}"
    );
}

#[test]
fn context_succeeds_under_concurrent_read_lock_and_writes_nothing() {
    let ord = OrdHarness::shared("context-readonly-lock");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("tracked.txt"), b"hello\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "base"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Unsaved working-copy modification.
    fs::write(ord.work().join("tracked.txt"), b"hello\nmodified\n").unwrap();

    let ord_before = snapshot_dir_bytes(&ord.work().join(".ord"));

    // Hold a concurrent LockMode::Read lock while invoking `ord context --json`.
    let _read_lock = Repo::open(&ord.work(), LockMode::Read).expect("acquire read lock");
    let out = ord.run_in_process(["context", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    drop(_read_lock);

    let ord_after = snapshot_dir_bytes(&ord.work().join(".ord"));
    assert_eq!(
        ord_before, ord_after,
        "ord context must not modify any file under .ord/"
    );

    let raw = stdout(&out);
    let parsed = JsonParser::parse(&raw).unwrap_or_else(|e| panic!("invalid JSON ({e}): {raw}"));
    assert_eq!(parsed.get("ok").and_then(JsonVal::as_bool), Some(true));
}

#[test]
fn context_section_filter_log_limit_and_profile() {
    let ord = OrdHarness::shared("context-filters");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    for i in 1..=4usize {
        fs::write(ord.work().join(format!("f{i}.txt")), format!("v{i}\n")).unwrap();
        let save = ord.run_in_process(["save", "-m", &format!("commit {i}")]);
        assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
    }

    let out = ord.run_in_process([
        "context",
        "--json",
        "--section",
        "status,log",
        "--log-limit",
        "2",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let raw = stdout(&out);
    let parsed = JsonParser::parse(&raw).unwrap_or_else(|e| panic!("invalid JSON ({e}): {raw}"));
    let data = parsed.get("data").expect("data");

    assert!(data.get("status").is_some());
    assert!(data.get("log").is_some());
    assert!(data.get("diffstat").is_none());
    assert!(data.get("branches").is_none());
    assert!(data.get("agent").is_none());
    assert!(data.get("workspaces").is_none());

    let revisions = data
        .get("log")
        .and_then(|l| l.get("revisions"))
        .and_then(JsonVal::as_arr)
        .expect("log.revisions");
    assert_eq!(revisions.len(), 2, "expected --log-limit 2: {raw}");

    // Configure an agent profile and resolve it via --profile.
    let cfg = ord.run_in_process(["config", "set", "agent.profile.strict.scope", "src/**"]);
    assert_eq!(cfg.status.code(), Some(0), "{}", stderr(&cfg));

    let prof_out = ord.run_in_process([
        "context",
        "--json",
        "--section",
        "agent",
        "--profile",
        "strict",
    ]);
    assert_eq!(prof_out.status.code(), Some(0), "{}", stderr(&prof_out));
    let prof_raw = stdout(&prof_out);
    let prof_parsed = JsonParser::parse(&prof_raw).expect("valid profile json");
    let policy = prof_parsed
        .get("data")
        .and_then(|d| d.get("agent"))
        .and_then(|a| a.get("policy"))
        .expect("agent.policy");
    assert_eq!(
        policy.get("profile").and_then(JsonVal::as_str),
        Some("strict")
    );
}

#[test]
fn context_never_exposes_ord_agent_key() {
    let ord = OrdHarness::shared("context-agent-secret");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let secret = "super-secret-agent-key-must-never-appear-in-context-output";
    let run_id = "0123456789abcdef0123456789abcdef";

    let out = ord.run_in_process_with_env(
        &ord.work(),
        ["context", "--json"],
        &[
            ("ORD_AGENT_RUN", Some(OsStr::new(run_id))),
            ("ORD_AGENT_KEY", Some(OsStr::new(secret))),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    let raw = stdout(&out);
    let err = stderr(&out);
    assert!(!raw.contains(secret), "ORD_AGENT_KEY leaked into stdout!");
    assert!(!err.contains(secret), "ORD_AGENT_KEY leaked into stderr!");

    let parsed = JsonParser::parse(&raw).unwrap_or_else(|e| panic!("invalid JSON ({e}): {raw}"));
    let active_run = parsed
        .get("data")
        .and_then(|d| d.get("agent"))
        .and_then(|a| a.get("active_run"))
        .expect("agent.active_run");
    assert_eq!(
        active_run.get("run_id").and_then(JsonVal::as_str),
        Some(run_id)
    );
}
