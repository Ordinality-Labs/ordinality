use super::*;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::hash::HashAlgorithm;

fn object(n: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[n])
}

fn operation(
    operation_type: u64,
    inputs: Vec<ObjectId>,
    outputs: Vec<ObjectId>,
    delegation: Option<Vec<u8>>,
    agent_run: Option<Vec<u8>>,
) -> Op {
    let key = KeyPair::generate(Profile::Default).unwrap();
    let rec = LocalOperationRecord {
        operation_type,
        repository: vec![1; 16],
        signer: key.key_id(),
        delegation,
        agent_run,
        previous: vec![],
        inputs,
        outputs,
        client_time: 0,
    };
    let signed = if rec.delegation.is_some() == rec.agent_run.is_some() {
        SignedRecord::sign(&rec, &key, Profile::Default).unwrap()
    } else {
        // Half-present agent fields are now refused at encode time; sign a
        // placeholder so `shape` can still be tested directly on `rec`.
        let valid = LocalOperationRecord {
            delegation: None,
            agent_run: None,
            ..rec.clone()
        };
        SignedRecord::sign(&valid, &key, Profile::Default).unwrap()
    };
    let id = op_id(&signed, HashAlgorithm::Sha384);
    Op { signed, rec, id }
}

fn ids(range: std::ops::RangeInclusive<u8>) -> Vec<ObjectId> {
    range.map(object).collect()
}

#[test]
fn operation_shape_rejects_each_malformed_operation_class() {
    let agent = || (Some(vec![2; 48]), Some(vec![3; 16]));
    let cases: Vec<(Op, usize, &str)> = vec![
        (
            operation(op_type::INIT, vec![], ids(1..=2), None, None),
            1,
            "init must be the first operation, and only the first",
        ),
        (
            operation(op_type::SNAPSHOT, ids(1..=1), ids(2..=3), None, None),
            0,
            "init must be the first operation, and only the first",
        ),
        (
            operation(op_type::SNAPSHOT, vec![], ids(2..=3), None, None),
            1,
            "wrong number of inputs",
        ),
        (
            operation(op_type::SNAPSHOT, ids(1..=2), ids(3..=4), None, None),
            1,
            "wrong number of inputs",
        ),
        (
            operation(op_type::UNDO, ids(1..=1), ids(2..=2), None, None),
            1,
            "wrong number of inputs",
        ),
        (
            operation(
                op_type::SNAPSHOT,
                ids(1..=1),
                ids(2..=3),
                Some(vec![2; 48]),
                None,
            ),
            1,
            "but not both",
        ),
        (
            operation(
                op_type::SNAPSHOT,
                ids(1..=1),
                ids(2..=3),
                None,
                Some(vec![3; 16]),
            ),
            1,
            "but not both",
        ),
        (
            operation(op_type::RUN_START, ids(1..=1), ids(1..=1), None, None),
            1,
            "can't be signed by this kind of key",
        ),
        (
            {
                let (delegation, agent_run) = agent();
                operation(op_type::INIT, vec![], ids(1..=2), delegation, agent_run)
            },
            0,
            "can't be signed by this kind of key",
        ),
        (
            {
                let (delegation, agent_run) = agent();
                operation(
                    op_type::RUN_CLOSED,
                    ids(1..=2),
                    ids(3..=3),
                    delegation,
                    agent_run,
                )
            },
            2,
            "can't be signed by this kind of key",
        ),
    ];
    for (op, position, expected) in cases {
        let err = shape(&op, position).unwrap_err();
        assert!(err.contains(expected), "{err}");
    }
}
