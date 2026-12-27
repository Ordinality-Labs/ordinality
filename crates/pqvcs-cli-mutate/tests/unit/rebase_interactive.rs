use pqvcs_cli_engine::commands::integrate::rev_prefix;
use pqvcs_cli_mutate::commands::rebase_todo::{parse_todo_list, TodoStep};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

#[test]
fn todo_list_round_trip_parses_all_actions() {
    let id1 = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rev1");
    let id2 = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rev2");
    let id3 = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rev3");
    let known = vec![id1.clone(), id2.clone(), id3.clone()];

    let raw = format!(
        "# comment\n\
         pick {} first\n\
         x echo hello\n\
         reword {} second\n\
         s {} third\n\
         f {}\n\
         d {}\n\
         e {}\n",
        rev_prefix(&id1),
        rev_prefix(&id2),
        rev_prefix(&id3),
        rev_prefix(&id1),
        rev_prefix(&id2),
        rev_prefix(&id3),
    );
    let steps = parse_todo_list(&raw, &known).unwrap();
    assert_eq!(
        steps,
        vec![
            TodoStep::Pick(id1.clone()),
            TodoStep::Exec("echo hello".to_owned()),
            TodoStep::Reword(id2.clone()),
            TodoStep::Squash(id3.clone()),
            TodoStep::Fixup(id1),
            TodoStep::Drop(id2),
            TodoStep::Edit(id3),
        ]
    );
}
