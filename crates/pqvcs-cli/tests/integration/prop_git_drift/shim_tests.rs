//! Direct regression tests for the `race_git` shim used by `prop_git_drift`.

use std::collections::BTreeMap;
use std::process::{Command, Output};

use pqvcs_cli_test_support::git::{git_ok, init_git, isolate_git};
use pqvcs_cli_test_support::{trimmed_text as text, OrdHarness};

use super::{
    race_git, write, CaseInput, Hashes, HeadAction, RaceEnv, RaceGit, RefAction, INJECT_HEAD,
    INJECT_MAIN, INJECT_PARKED, INJECT_TOPIC, INJECT_UNMANAGED, MAIN_REF, PARKED_REF, TOPIC_REF,
    UNMANAGED_REF,
};

fn run_shim_update(race: &RaceGit, input: RaceEnv<'_>) -> Output {
    let mut command = Command::new(&race.exe);
    command.current_dir(input.ord.work()).args([
        "update-ref",
        "refs/heads/test",
        input.hashes.base.as_str(),
    ]);
    race.configure(&mut command, input);
    isolate_git(&mut command, input.ord);
    command.output().unwrap()
}

#[test]
fn race_git_injects_once_across_update_ref_retries() {
    let ord = OrdHarness::new("race-git-injects-once");
    init_git(&ord, "false");
    write(&ord, "story.txt", b"base\n");
    git_ok(&ord, &["add", "story.txt"]);
    git_ok(&ord, &["commit", "-m", "base"]);
    let base = text(&git_ok(&ord, &["rev-parse", "--verify", "HEAD"]));
    let shim = race_git();
    let injected = [
        INJECT_MAIN,
        INJECT_TOPIC,
        INJECT_PARKED,
        INJECT_UNMANAGED,
        INJECT_HEAD,
    ]
    .into_iter()
    .map(|label| (label, base.clone()))
    .collect();
    let hashes = Hashes {
        base: base.clone(),
        parked: base.clone(),
        unmanaged: base,
        injected,
    };
    let case = CaseInput {
        seed: 0,
        main: RefAction::Injected,
        topic: RefAction::None,
        parked: RefAction::None,
        unmanaged: RefAction::None,
        head: HeadAction::None,
        injected_parent_parked: false,
    };
    let race = RaceGit::new(&ord, &shim);
    let input = RaceEnv {
        ord: &ord,
        hashes: &hashes,
        case: &case,
    };
    for _ in 0..2 {
        let output = run_shim_update(&race, input);
        assert!(
            output.status.success(),
            "shim update-ref failed: stdout {}; stderr {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let trace = race.trace();
    assert_eq!(
        trace.lines().filter(|line| *line == "done").count(),
        1,
        "the shim injected more than once: {trace:?}"
    );
}

#[test]
fn race_git_mutates_loose_refs_packed_refs_and_head_directly() {
    let ord = OrdHarness::shared("race-git-direct-refs");
    init_git(&ord, "false");
    write(&ord, "story.txt", b"base\n");
    git_ok(&ord, &["add", "story.txt"]);
    git_ok(&ord, &["commit", "-q", "-m", "base"]);
    let base = text(&git_ok(&ord, &["rev-parse", "--verify", "HEAD"]));
    write(&ord, "story.txt", b"second\n");
    git_ok(&ord, &["commit", "-q", "-a", "-m", "second"]);
    let second = text(&git_ok(&ord, &["rev-parse", "--verify", "HEAD"]));

    git_ok(&ord, &["branch", "topic", &base]);
    git_ok(&ord, &["pack-refs", "--all"]);
    assert!(!ord.work().join(".git/refs/heads/topic").exists());

    let shim = race_git();
    let injected = BTreeMap::from([
        (INJECT_MAIN, base.clone()),
        (INJECT_TOPIC, second.clone()),
        (INJECT_PARKED, second.clone()),
        (INJECT_UNMANAGED, base.clone()),
        (INJECT_HEAD, base.clone()),
    ]);
    let hashes = Hashes {
        base: base.clone(),
        parked: base.clone(),
        unmanaged: base.clone(),
        injected,
    };
    let case = CaseInput {
        seed: 0,
        main: RefAction::Injected,
        topic: RefAction::Delete,
        parked: RefAction::Injected,
        unmanaged: RefAction::Delete,
        head: HeadAction::AttachTopic,
        injected_parent_parked: false,
    };
    let race = RaceGit::new(&ord, &shim);
    let input = RaceEnv {
        ord: &ord,
        hashes: &hashes,
        case: &case,
    };
    let output = run_shim_update(&race, input);
    assert!(
        output.status.success(),
        "shim update-ref failed: stdout {}; stderr {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // Verify with real Git that packed ref `topic` was deleted, `main` was updated,
    // nested `refs/ord/parked/main/1` was created, missing `refs/ord/other` delete was ignored,
    // and HEAD points to refs/heads/topic.
    let real_refs: BTreeMap<String, String> = String::from_utf8(git_ok(
        &ord,
        &["for-each-ref", "--format=%(refname) %(objectname)", "refs/"],
    ))
    .unwrap()
    .lines()
    .map(|line| {
        let (name, oid) = line.split_once(' ').unwrap();
        (name.to_owned(), oid.to_owned())
    })
    .collect();
    assert_eq!(real_refs.get(MAIN_REF), Some(&base));
    assert_eq!(real_refs.get(TOPIC_REF), None);
    assert_eq!(real_refs.get(PARKED_REF), Some(&second));
    assert_eq!(real_refs.get(UNMANAGED_REF), None);
    assert_eq!(
        text(&git_ok(&ord, &["symbolic-ref", "HEAD"])),
        "refs/heads/topic"
    );
}
