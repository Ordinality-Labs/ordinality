use pqvcs_server_foundation::storage::{PublishMode, StorageObjectMetadata};
use pqvcs_server_ops_core::envelope_v2::NativeHash;
use pqvcs_server_ops_core::group_boundary::Tuple;
use pqvcs_server_ops_workflows::quota::QuotaGenerations;
use pqvcs_server_ops_workflows::unpublished_work::ObligationId;

use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_hosted_types::prepare::{
    validate_sorted_lineages, ConditionalCasInputs, HeadPosition, PreconditionDimension,
    PrepareError, PreparePrestate, QuotaCondition, UsageCondition, PRECONDITION_FAILED_HTTP_STATUS,
};
use pqvcs_server_ops_workflows::quota::ReservationId;

fn position(index: u64, fill: u8) -> HeadPosition {
    HeadPosition::new(index, vec![fill; 48], NativeHash::Sha384).expect("valid head")
}

#[test]
fn head_position_shape_is_exact() {
    assert!(HeadPosition::new(0, Vec::new(), NativeHash::Sha384).is_ok());
    assert!(HeadPosition::new(0, vec![1; 48], NativeHash::Sha384).is_ok());
    assert!(HeadPosition::new(1, Vec::new(), NativeHash::Sha384).is_err());
    assert!(HeadPosition::new(1, vec![1; 64], NativeHash::Sha384).is_err());
    assert!(HeadPosition::new(0, vec![1; 64], NativeHash::Sha512).is_ok());
}

#[test]
fn sorted_lineages_reject_duplicates_and_disorder() {
    assert!(validate_sorted_lineages(&[[1; 16], [2; 16]]).is_ok());
    assert!(validate_sorted_lineages(&[[2; 16], [1; 16]]).is_err());
    assert!(validate_sorted_lineages(&[[1; 16], [1; 16]]).is_err());
}

#[test]
fn conditional_inputs_always_construct_replace_expected_and_stop_fence() {
    let conditional = ConditionalCasInputs {
        expected_head: position(3, 9),
        old_hwm: Tuple {
            count: 4,
            end: 128,
            root: vec![7; 48],
        },
        head_object: StorageObjectMetadata {
            generation: 11,
            fence: FenceToken::new(11),
        },
        deny_generation: 2,
        policy_generation: 5,
        quota: QuotaCondition {
            reservation: ReservationId::from_u64(9),
            generation: 8,
            generations: QuotaGenerations {
                account: 3,
                tenant: 4,
            },
        },
        usage: UsageCondition {
            obligation: ObligationId::from_u64(10),
            generation: 6,
            sequence: 0,
        },
        dependent_lineages: vec![[1; 16]],
    };
    assert_eq!(
        conditional.head_publish_mode(),
        PublishMode::ReplaceExpected {
            generation: 11,
            fence: FenceToken::new(11)
        }
    );
    let fence = conditional.ordinary_install_fence();
    assert_eq!(fence.deny_generation, 2);
    assert_eq!(fence.old_hwm.count, 4);
    assert_eq!(fence.dependent_lineages, vec![[1; 16]]);
}

#[test]
fn install_prestate_comparison_names_each_stale_dimension() {
    let current_head = position(4, 3);
    let conditional = ConditionalCasInputs {
        expected_head: current_head.clone(),
        old_hwm: Tuple {
            count: 1,
            end: 32,
            root: vec![1; 48],
        },
        head_object: StorageObjectMetadata {
            generation: 2,
            fence: FenceToken::new(2),
        },
        deny_generation: 3,
        policy_generation: 4,
        quota: QuotaCondition {
            reservation: ReservationId::from_u64(1),
            generation: 7,
            generations: QuotaGenerations {
                account: 5,
                tenant: 6,
            },
        },
        usage: UsageCondition {
            obligation: ObligationId::from_u64(2),
            generation: 8,
            sequence: 0,
        },
        dependent_lineages: Vec::new(),
    };
    let mut current = PreparePrestate {
        head: current_head,
        hwm: conditional.old_hwm().clone(),
        head_metadata: conditional.head_object(),
        deny_generation: 3,
        policy_generation: 4,
        quota_generations: QuotaGenerations {
            account: 5,
            tenant: 6,
        },
    };
    assert_eq!(conditional.validate_install_prestate(&current), Ok(()));
    current.deny_generation = 4;
    assert_eq!(
        conditional.validate_install_prestate(&current),
        Err(PrepareError::PreconditionFailed(
            PreconditionDimension::DenyGeneration
        ))
    );
    assert_eq!(PRECONDITION_FAILED_HTTP_STATUS, 412);
}
