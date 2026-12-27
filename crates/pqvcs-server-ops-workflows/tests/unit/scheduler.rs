use pqvcs_server_error::error::{DomainError, RefusalReason};

use pqvcs_server_ops_workflows::scheduler::{
    ScheduledTaskKind, Scheduler, SchedulerLimits, SchedulerSeed, SeededScheduler,
};

#[test]
fn equal_seeds_reproduce_tie_order() {
    let mut a = SeededScheduler::new(SchedulerSeed::new(7));
    let mut b = SeededScheduler::new(SchedulerSeed::new(7));
    for _ in 0..8 {
        a.schedule_after(5, ScheduledTaskKind::Housekeeping)
            .unwrap();
        b.schedule_after(5, ScheduledTaskKind::Housekeeping)
            .unwrap();
    }
    assert_eq!(a.advance_to(5).unwrap(), b.advance_to(5).unwrap());
}

#[test]
fn regression_is_refused() {
    let mut scheduler = SeededScheduler::new(SchedulerSeed::new(1));
    scheduler.advance_to(10).unwrap();
    assert_eq!(
        scheduler.advance_to(9).unwrap_err(),
        DomainError::refused(RefusalReason::SchedulerTimeRegression)
    );
}

#[test]
fn capacity_refusal_is_before_mutation() {
    assert!(SchedulerLimits::new(0).is_err());
    let mut scheduler =
        SeededScheduler::with_limits(SchedulerSeed::new(3), SchedulerLimits::new(1).unwrap());
    assert_eq!(scheduler.max_pending_tasks(), 1);
    scheduler
        .schedule_after(1, ScheduledTaskKind::Retry)
        .unwrap();
    assert_eq!(
        scheduler
            .schedule_after(1, ScheduledTaskKind::Housekeeping)
            .unwrap_err(),
        DomainError::refused(RefusalReason::BoundExceeded)
    );
    assert_eq!(scheduler.len(), 1);
}
