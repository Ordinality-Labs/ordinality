use clap::Parser;

use super::*;

#[derive(Debug)]
struct WatchTestCli {
    watch: AgentWatchArgs,
}

impl clap::CommandFactory for WatchTestCli {
    fn command() -> clap::Command {
        <Self as clap::Args>::augment_args(clap::Command::new("watch"))
    }

    fn command_for_update() -> clap::Command {
        Self::command()
    }
}

impl clap::Parser for WatchTestCli {}

impl clap::Args for WatchTestCli {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        <AgentWatchArgs as clap::Args>::augment_args(cmd)
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for WatchTestCli {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            watch: <AgentWatchArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

#[test]
fn parse_watch_interval_accepts_valid_and_rejects_invalid() {
    assert_eq!(
        parse_watch_interval("500ms").unwrap(),
        Duration::from_millis(500)
    );
    assert_eq!(parse_watch_interval("2s").unwrap(), Duration::from_secs(2));
    assert_eq!(parse_watch_interval("1m").unwrap(), Duration::from_secs(60));
    assert!(parse_watch_interval("5ms").is_err());
    assert!(parse_watch_interval("2h").is_err());
    assert!(parse_watch_interval("bad").is_err());
    assert!(parse_watch_interval("").is_err());
}

#[test]
fn agent_watch_args_accepts_all_or_multiple_prefixes_and_rejects_both() {
    let all = WatchTestCli::try_parse_from(["watch", "--all", "--interval", "200ms"]).unwrap();
    assert!(all.watch.all);
    assert!(all.watch.runs.is_empty());

    let multi = WatchTestCli::try_parse_from(["watch", "aaaa1111", "bbbb2222"]).unwrap();
    assert!(!multi.watch.all);
    assert_eq!(multi.watch.runs, vec!["aaaa1111", "bbbb2222"]);

    assert!(WatchTestCli::try_parse_from(["watch", "--all", "aaaa1111"]).is_err());
}

#[test]
fn format_watch_event_json_includes_workspace_and_availability() {
    let snapshot = PollSnapshot {
        run_id: "0123456789abcdef0123456789abcdef".to_owned(),
        workspace: "worker-a".to_owned(),
        status: RunStatus::Active,
        available: false,
        unavailable_reason: Some("root missing".to_owned()),
        allow_patterns: Vec::new(),
        deny_patterns: Vec::new(),
        files: BTreeMap::new(),
    };
    let line = format_watch_event_json("unavailable", &snapshot, &[], &[], false);
    assert!(line.contains("\"event\":\"unavailable\""), "{line}");
    assert!(line.contains("\"workspace\":\"worker-a\""), "{line}");
    assert!(line.contains("\"available\":false"), "{line}");
    assert!(line.contains("\"availability\":\"unavailable\""), "{line}");
    assert!(
        line.contains("\"unavailable_reason\":\"root missing\""),
        "{line}"
    );
}
