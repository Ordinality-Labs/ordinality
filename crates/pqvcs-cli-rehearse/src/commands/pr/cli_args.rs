//! Manual `clap` trait implementations for `mod`.

use super::{
    ForgeKind, ForgeOverrideArgs, PrCheckArgs, PrCheckoutArgs, PrChecksArgs, PrCloseArgs,
    PrCommand, PrCommentsArgs, PrCreateArgs, PrDiffArgs, PrEditArgs, PrListArgs, PrMergeArgs,
    PrReadyArgs, PrReopenArgs, PrReplyArgs, PrResolveThreadArgs, PrReviewArgs, PrStatusArgs,
    PrSyncArgs, PrViewArgs, DEFAULT_LIST_LIMIT,
};

impl clap::Subcommand for PrCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<PrCheckArgs as clap::Args>::augment_args(
            clap::Command::new("check").about(
                "Run local read-only readiness checks (verify, provenance, rehearsal, proof)",
            ),
        ));
        cmd = cmd.subcommand(<PrListArgs as clap::Args>::augment_args(
            clap::Command::new("list")
                .about("List pull requests or merge requests on the detected forge"),
        ));
        cmd = cmd.subcommand(<PrViewArgs as clap::Args>::augment_args(
            clap::Command::new("view")
                .about("View metadata and diff for a pull request or merge request"),
        ));
        cmd = cmd.subcommand(<PrCommentsArgs as clap::Args>::augment_args(
            clap::Command::new("comments")
                .about("Inspect review decisions, top-level comments, and inline review threads"),
        ));
        cmd = cmd.subcommand(<PrCreateArgs as clap::Args>::augment_args(
            clap::Command::new("create")
                .about("Create a single or stacked pull request / merge request"),
        ));
        cmd = cmd.subcommand(<PrSyncArgs as clap::Args>::augment_args(clap::Command::new("sync").about("Sync a local PR/MR stack after upstream merges (fetch, prune, rebase, push, retarget)")));
        cmd = cmd.subcommand(<PrCheckoutArgs as clap::Args>::augment_args(
            clap::Command::new("checkout")
                .about("Check out a pull request or merge request branch locally"),
        ));
        cmd = cmd.subcommand(<PrChecksArgs as clap::Args>::augment_args(
            clap::Command::new("checks")
                .about("Show CI check or pipeline statuses for a pull request or merge request"),
        ));
        cmd = cmd.subcommand(<PrEditArgs as clap::Args>::augment_args(
            clap::Command::new("edit").about(
                "Edit title, body, base branch, or labels on a pull request or merge request",
            ),
        ));
        cmd = cmd.subcommand(<PrCloseArgs as clap::Args>::augment_args(
            clap::Command::new("close").about("Close an open pull request or merge request"),
        ));
        cmd = cmd.subcommand(<PrReopenArgs as clap::Args>::augment_args(
            clap::Command::new("reopen").about("Reopen a closed pull request or merge request"),
        ));
        cmd = cmd.subcommand(<PrReadyArgs as clap::Args>::augment_args(clap::Command::new("ready").about("Mark a draft pull request or merge request ready for review (or convert back to draft)")));
        cmd = cmd.subcommand(<PrDiffArgs as clap::Args>::augment_args(
            clap::Command::new("diff")
                .about("Print the unified diff for a pull request or merge request"),
        ));
        cmd = cmd.subcommand(<PrStatusArgs as clap::Args>::augment_args(
            clap::Command::new("status").about(
                "Show pull/merge request status for the current branch and authenticated user",
            ),
        ));
        cmd = cmd.subcommand(<PrReviewArgs as clap::Args>::augment_args(clap::Command::new("review").about("Submit a review (approve, comment, request changes, or inline comment) on a request")));
        cmd = cmd.subcommand(<PrReplyArgs as clap::Args>::augment_args(
            clap::Command::new("reply").about("Reply to an existing inline review thread"),
        ));
        cmd = cmd.subcommand(<PrResolveThreadArgs as clap::Args>::augment_args(
            clap::Command::new("resolve-thread")
                .about("Resolve or unresolve an existing inline review thread"),
        ));
        cmd = cmd.subcommand(<PrMergeArgs as clap::Args>::augment_args(
            clap::Command::new("merge").about("Merge a pull request or merge request"),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(
            name,
            "check"
                | "list"
                | "view"
                | "comments"
                | "create"
                | "sync"
                | "checkout"
                | "checks"
                | "edit"
                | "close"
                | "reopen"
                | "ready"
                | "diff"
                | "status"
                | "review"
                | "reply"
                | "resolve-thread"
                | "merge"
        )
    }
}

impl clap::FromArgMatches for PrCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "check" => Ok(Self::Check(
                <PrCheckArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "list" => Ok(Self::List(
                <PrListArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "view" => Ok(Self::View(
                <PrViewArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "comments" => Ok(Self::Comments(
                <PrCommentsArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "create" => Ok(Self::Create(
                <PrCreateArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "sync" => Ok(Self::Sync(
                <PrSyncArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "checkout" => Ok(Self::Checkout(
                <PrCheckoutArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "checks" => Ok(Self::Checks(
                <PrChecksArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "edit" => Ok(Self::Edit(
                <PrEditArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "close" => Ok(Self::Close(
                <PrCloseArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "reopen" => Ok(Self::Reopen(
                <PrReopenArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "ready" => Ok(Self::Ready(
                <PrReadyArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "diff" => Ok(Self::Diff(
                <PrDiffArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "status" => Ok(Self::Status(
                <PrStatusArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "review" => Ok(Self::Review(
                <PrReviewArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "reply" => Ok(Self::Reply(
                <PrReplyArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "resolve-thread" => Ok(Self::ResolveThread(
                <PrResolveThreadArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            "merge" => Ok(Self::Merge(
                <PrMergeArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PrCheckArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("head").long("head").value_name("BRANCH").conflicts_with("stack").help("Source / head branch to check (defaults to the current branch; conflicts with `--stack`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stack")
                .long("stack")
                .help("Check every branch in the local branch stack in topological order"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("base")
                .long("base")
                .value_name("BRANCH")
                .help("Target / base branch (defaults to remote trunk or `main`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("against").long("against").value_name("REV").help("Also rehearse pairwise merges against sibling candidate revision(s). May be repeated"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("compare").long("compare").value_name("OLD_REVSET").conflicts_with("predecessors").help("Compare the branch revisions against an older revset using `Change_ID`-aware range-diff"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("predecessors")
                .long("predecessors")
                .conflicts_with("compare")
                .help("Summarize inter-revision changes against each revision's first predecessor"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("require_proof").long("require-proof").help("Fail readiness (`blocked`) if no verified offline `.ocp` proof bundle is present"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("proof")
                .long("proof")
                .value_name("PATH")
                .help("Explicit path to an `.ocp` proof bundle to verify offline"),
        );
        cmd = cmd.arg(clap::Arg::new("overlay_cap_mib").value_parser(clap::builder::TypedValueParser::map(clap::builder::RangedU64ValueParser::<u32>::new().range(1..=65536), u64::from)).long("overlay-cap-mib").value_name("MIB").default_value({ static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new(); DEFAULT.get_or_init(|| (crate::rehearse::capped::DEFAULT_CAP_BYTES >> 20).to_string()).as_str() }).help("Stop rehearsal with `incomplete` after this many MiB of new in-memory overlay objects"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("remote")
                .long("remote")
                .value_name("REMOTE")
                .help("Override the Git remote name used when resolving the default trunk branch"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("require_trusted").long("require-trusted").help("Fail readiness (`blocked`) if any human signer or agent delegator in `base..head` is untrusted or revoked"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("fail_on_revoked").long("fail-on-revoked").help("Fail readiness (`blocked`) if any human signer or agent delegator in `base..head` is revoked"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("local_trust_only").long("local-trust-only").help("Evaluate only the repository-local trust store without loading the user-global key store"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("require_owners").long("require-owners").help("Fail readiness (`blocked`) if any changed path in `base..head` has no declared CODEOWNERS"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrCheckArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            head: pqvcs_cli_runtime::cli_args::take_opt(matches, "head")?,
            stack: pqvcs_cli_runtime::cli_args::take_flag(matches, "stack"),
            base: pqvcs_cli_runtime::cli_args::take_opt(matches, "base")?,
            against: pqvcs_cli_runtime::cli_args::take_vec(matches, "against")?,
            compare: pqvcs_cli_runtime::cli_args::take_opt(matches, "compare")?,
            predecessors: pqvcs_cli_runtime::cli_args::take_flag(matches, "predecessors"),
            require_proof: pqvcs_cli_runtime::cli_args::take_flag(matches, "require_proof"),
            proof: pqvcs_cli_runtime::cli_args::take_opt(matches, "proof")?,
            overlay_cap_mib: pqvcs_cli_runtime::cli_args::take_req(matches, "overlay_cap_mib")?,
            remote: pqvcs_cli_runtime::cli_args::take_opt(matches, "remote")?,
            require_trusted: pqvcs_cli_runtime::cli_args::take_flag(matches, "require_trusted"),
            fail_on_revoked: pqvcs_cli_runtime::cli_args::take_flag(matches, "fail_on_revoked"),
            local_trust_only: pqvcs_cli_runtime::cli_args::take_flag(matches, "local_trust_only"),
            require_owners: pqvcs_cli_runtime::cli_args::take_flag(matches, "require_owners"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for ForgeOverrideArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::value_enum::<ForgeKind>("forge").long("forge").value_name("FORGE").help("Override the detected forge (`github`, `gitlab`, `gitea`, `forgejo`, or `azure-devops`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("remote")
                .long("remote")
                .value_name("REMOTE")
                .help("Override the Git remote used to detect the forge repository"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("repo").long("repo").value_name("REPO").help("Override the forge repository (`OWNER/REPO`, `GROUP/SUB/PROJECT`, or `HOST/OWNER/REPO`)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ForgeOverrideArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            forge: pqvcs_cli_runtime::cli_args::take_opt(matches, "forge")?,
            remote: pqvcs_cli_runtime::cli_args::take_opt(matches, "remote")?,
            repo: pqvcs_cli_runtime::cli_args::take_opt(matches, "repo")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PrListArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("state")
                .long("state")
                .value_name("STATE")
                .default_value("open")
                .help("Filter by request state (`open`, `closed`, `merged`, `all`)"),
        );
        cmd = cmd.arg(
            clap::Arg::new("limit")
                .value_parser(clap::builder::TypedValueParser::map(
                    clap::builder::RangedU64ValueParser::<u16>::new().range(1..=1000),
                    usize::from,
                ))
                .long("limit")
                .value_name("N")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| (DEFAULT_LIST_LIMIT).to_string())
                        .as_str()
                })
                .help("Maximum number of requests to list (default 30, maximum 1000)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("author")
                .long("author")
                .value_name("USER")
                .help("Filter by author login/handle"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("assignee")
                .long("assignee")
                .value_name("USER")
                .help("Filter by assignee login/handle"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("labels")
                .long("label")
                .value_name("LABEL")
                .help("Filter by label (may be repeated)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("base")
                .long("base")
                .value_name("BRANCH")
                .help("Filter by target / base branch name"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("head")
                .long("head")
                .value_name("BRANCH")
                .help("Filter by source / head branch name"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("draft")
                .long("draft")
                .help("Filter to draft requests only"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("search")
                .long("search")
                .value_name("QUERY")
                .help("Filter using a free-text search query"),
        );
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrListArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            state: pqvcs_cli_runtime::cli_args::take_req(matches, "state")?,
            limit: pqvcs_cli_runtime::cli_args::take_req(matches, "limit")?,
            author: pqvcs_cli_runtime::cli_args::take_opt(matches, "author")?,
            assignee: pqvcs_cli_runtime::cli_args::take_opt(matches, "assignee")?,
            labels: pqvcs_cli_runtime::cli_args::take_vec(matches, "labels")?,
            base: pqvcs_cli_runtime::cli_args::take_opt(matches, "base")?,
            head: pqvcs_cli_runtime::cli_args::take_opt(matches, "head")?,
            draft: pqvcs_cli_runtime::cli_args::take_flag(matches, "draft"),
            search: pqvcs_cli_runtime::cli_args::take_opt(matches, "search")?,
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PrViewArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("number").value_name("NUMBER").help("Pull request or merge request number (inferred from current branch when omitted)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_diff")
                .long("no-diff")
                .help("Show only metadata without fetching the unified diff"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("comments")
                .long("comments")
                .help("Include review decision, top-level comments, and inline review threads"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("unresolved")
                .long("unresolved")
                .requires("comments")
                .help("Show only unresolved inline review threads (requires `--comments`)"),
        );
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrViewArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            number: pqvcs_cli_runtime::cli_args::take_opt(matches, "number")?,
            no_diff: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_diff"),
            comments: pqvcs_cli_runtime::cli_args::take_flag(matches, "comments"),
            unresolved: pqvcs_cli_runtime::cli_args::take_flag(matches, "unresolved"),
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PrCreateArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("title").short('t').long("title").value_name("TITLE").help("Request title (defaults to the revision description first line or branch name)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("body")
                .short('b')
                .long("body")
                .value_name("BODY")
                .help("Request description body"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("base").long("base").value_name("BRANCH").help("Target / base branch (defaults to remote trunk, or parent branch under `--stack`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("head").long("head").value_name("BRANCH").conflicts_with("stack").help("Source / head branch (defaults to the current Git branch; conflicts with `--stack`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("stack").long("stack").help("Open or update linked requests for the entire local branch stack in topological order"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("push")
                .long("push")
                .help("Push unpushed branch(es) to the remote before opening requests"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("draft")
                .long("draft")
                .help("Open the request(s) as draft"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("reviewers")
                .short('r')
                .long("reviewer")
                .value_name("USER")
                .help("Request review from user(s) or team(s) (may be repeated)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("auto_reviewers")
                .long("auto-reviewers")
                .help("Automatically resolve per-branch reviewers from repository CODEOWNERS"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("assignees")
                .short('a')
                .long("assignee")
                .value_name("USER")
                .help("Assign user(s) to the request (may be repeated)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("labels")
                .short('l')
                .long("label")
                .value_name("LABEL")
                .help("Add label(s) to the request (may be repeated)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("milestone")
                .short('m')
                .long("milestone")
                .value_name("MILESTONE")
                .help("Associate the request with a milestone"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("web")
                .short('w')
                .long("web")
                .help("Open the pull/merge request creation flow in the web browser"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("fill")
                .short('f')
                .long("fill")
                .help("Populate title and body from commit history"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("attach_proof").long("attach-proof").help("Attach a verified `.ocp` proof receipt summary and digest to the request description"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("proof")
                .long("proof")
                .value_name("PATH")
                .help("Explicit path to an `.ocp` proof bundle (implies `--attach-proof`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("attach_provenance").long("attach-provenance").help("Attach an offline-verified Markdown provenance summary to the request description"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("local_trust_only")
                .long("local-trust-only")
                .help("Evaluate only the repository-local trust store when verifying provenance"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("check").long("check").help("Run local readiness checks (`ord pr check`) before pushing or contacting the forge"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Print the planned forge operations without contacting the network"),
        );
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrCreateArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            title: pqvcs_cli_runtime::cli_args::take_opt(matches, "title")?,
            body: pqvcs_cli_runtime::cli_args::take_opt(matches, "body")?,
            base: pqvcs_cli_runtime::cli_args::take_opt(matches, "base")?,
            head: pqvcs_cli_runtime::cli_args::take_opt(matches, "head")?,
            stack: pqvcs_cli_runtime::cli_args::take_flag(matches, "stack"),
            push: pqvcs_cli_runtime::cli_args::take_flag(matches, "push"),
            draft: pqvcs_cli_runtime::cli_args::take_flag(matches, "draft"),
            reviewers: pqvcs_cli_runtime::cli_args::take_vec(matches, "reviewers")?,
            auto_reviewers: pqvcs_cli_runtime::cli_args::take_flag(matches, "auto_reviewers"),
            assignees: pqvcs_cli_runtime::cli_args::take_vec(matches, "assignees")?,
            labels: pqvcs_cli_runtime::cli_args::take_vec(matches, "labels")?,
            milestone: pqvcs_cli_runtime::cli_args::take_opt(matches, "milestone")?,
            web: pqvcs_cli_runtime::cli_args::take_flag(matches, "web"),
            fill: pqvcs_cli_runtime::cli_args::take_flag(matches, "fill"),
            attach_proof: pqvcs_cli_runtime::cli_args::take_flag(matches, "attach_proof"),
            proof: pqvcs_cli_runtime::cli_args::take_opt(matches, "proof")?,
            attach_provenance: pqvcs_cli_runtime::cli_args::take_flag(matches, "attach_provenance"),
            local_trust_only: pqvcs_cli_runtime::cli_args::take_flag(matches, "local_trust_only"),
            check: pqvcs_cli_runtime::cli_args::take_flag(matches, "check"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PrReviewArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("number").value_name("NUMBER").help("Pull request or merge request number (inferred from current branch when omitted)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("approve")
                .long("approve")
                .conflicts_with("request_changes")
                .help("Approve the request"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("request_changes")
                .long("request-changes")
                .conflicts_with("approve")
                .help("Request changes on the request"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("comment")
                .long("comment")
                .value_name("PATH:LINE:BODY")
                .num_args(0..=1)
                .default_missing_value("")
                .help("Add an inline review comment (`PATH:LINE:BODY`, repeatable) or leave a comment-only review when passed without a value"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("comments_file")
                .long("comments-file")
                .value_name("PATH")
                .help("Read inline review comments from a JSON file (or `-` for stdin)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("body")
                .short('b')
                .long("body")
                .value_name("TEXT")
                .help("Review comment body"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("path").long("path").value_name("PATH").requires("line").alias("file").help("Repository-relative file path for an inline review comment (requires `--line`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("line")
                .long("line")
                .value_name("LINE")
                .requires("path")
                .help("1-based line number for an inline review comment (requires `--path`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("reply_to")
                .long("reply-to")
                .value_name("THREAD_ID")
                .help("Reply to an inline review thread by its thread ID (requires `--body`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("resolve").long("resolve").value_name("THREAD_ID").num_args(0..=1).default_missing_value("").conflicts_with("unresolve").help("Mark an inline review thread resolved (defaults to `--reply-to` ID if omitted)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("unresolve").long("unresolve").value_name("THREAD_ID").num_args(0..=1).default_missing_value("").conflicts_with("resolve").help("Mark an inline review thread unresolved (defaults to `--reply-to` ID if omitted)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Print the planned forge command without contacting the network"),
        );
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrReviewArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let raw_comments: Vec<String> = pqvcs_cli_runtime::cli_args::take_vec(matches, "comment")?;
        let mut comment = false;
        let mut comments = Vec::new();
        for entry in raw_comments {
            if entry.is_empty() {
                comment = true;
            } else {
                comments.push(entry);
            }
        }
        Ok(Self {
            number: pqvcs_cli_runtime::cli_args::take_opt(matches, "number")?,
            approve: pqvcs_cli_runtime::cli_args::take_flag(matches, "approve"),
            request_changes: pqvcs_cli_runtime::cli_args::take_flag(matches, "request_changes"),
            comment,
            comments,
            comments_file: pqvcs_cli_runtime::cli_args::take_opt(matches, "comments_file")?,
            body: pqvcs_cli_runtime::cli_args::take_opt(matches, "body")?,
            path: pqvcs_cli_runtime::cli_args::take_opt(matches, "path")?,
            line: pqvcs_cli_runtime::cli_args::take_opt(matches, "line")?,
            reply_to: pqvcs_cli_runtime::cli_args::take_opt(matches, "reply_to")?,
            resolve: pqvcs_cli_runtime::cli_args::take_opt(matches, "resolve")?,
            unresolve: pqvcs_cli_runtime::cli_args::take_opt(matches, "unresolve")?,
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PrMergeArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("number").value_name("NUMBER").conflicts_with("stack").help("Pull request or merge request number (inferred from current branch when omitted; conflicts with `--stack`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stack")
                .long("stack")
                .conflicts_with("number")
                .help("Merge ready pull/merge requests in the local branch stack bottom-to-top"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("upto").long("upto").value_name("BRANCH|NUMBER").requires("stack").alias("up-to").help("Stop merging the stack after this branch name or PR/MR number (requires `--stack`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("base").long("base").value_name("BRANCH").requires("stack").help("Override the trunk / base branch for `--stack` (defaults to remote trunk or `main`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("skip_checks").long("skip-checks").requires("stack").help("Skip CI check / pipeline preflight validation during `--stack` merge (requires `--stack`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("skip_reviews").long("skip-reviews").requires("stack").help("Skip review approval preflight validation during `--stack` merge (requires `--stack`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("merge")
                .long("merge")
                .conflicts_with_all(["squash", "rebase"])
                .help("Create a merge commit (default)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("squash")
                .long("squash")
                .conflicts_with_all(["merge", "rebase"])
                .help("Squash commits when merging"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("rebase")
                .long("rebase")
                .conflicts_with_all(["merge", "squash"])
                .help("Rebase commits when merging"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("delete_branch")
                .long("delete-branch")
                .help("Delete the source/head branch after merging"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("auto")
                .long("auto")
                .help("Enable auto-merge once checks pass"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("queue")
                .long("queue")
                .help("Enqueue the request in the forge merge queue / merge train"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Print the planned forge command without contacting the network"),
        );
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrMergeArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            number: pqvcs_cli_runtime::cli_args::take_opt(matches, "number")?,
            stack: pqvcs_cli_runtime::cli_args::take_flag(matches, "stack"),
            upto: pqvcs_cli_runtime::cli_args::take_opt(matches, "upto")?,
            base: pqvcs_cli_runtime::cli_args::take_opt(matches, "base")?,
            skip_checks: pqvcs_cli_runtime::cli_args::take_flag(matches, "skip_checks"),
            skip_reviews: pqvcs_cli_runtime::cli_args::take_flag(matches, "skip_reviews"),
            merge: pqvcs_cli_runtime::cli_args::take_flag(matches, "merge"),
            squash: pqvcs_cli_runtime::cli_args::take_flag(matches, "squash"),
            rebase: pqvcs_cli_runtime::cli_args::take_flag(matches, "rebase"),
            delete_branch: pqvcs_cli_runtime::cli_args::take_flag(matches, "delete_branch"),
            auto: pqvcs_cli_runtime::cli_args::take_flag(matches, "auto"),
            queue: pqvcs_cli_runtime::cli_args::take_flag(matches, "queue"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
