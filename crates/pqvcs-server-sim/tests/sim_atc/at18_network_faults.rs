//! Task 3.11 network faults. Feature: m4-server-core, AT-18 / AT-19, requirements 7.3 / 7.6.

use pqvcs_server_foundation::seams::{OutboundMessage, Ticket, Transport};
use pqvcs_server_sim::netfault::{
    CloseReason, HistoryFull, ResponseLedger, ResponseVerdict, SimNetwork,
};

fn send(net: &mut SimNetwork, ledger: &mut ResponseLedger, byte: u8) -> Ticket {
    let ticket = net
        .dispatch(OutboundMessage::new(vec![byte; 4]).expect("message"))
        .expect("dispatch");
    ledger.expect(ticket).expect("outstanding room");
    ticket
}

#[test]
fn positive_delivery_is_accepted_once() {
    let mut net = SimNetwork::new(7);
    let mut ledger = ResponseLedger::new(8);
    let t = send(&mut net, &mut ledger, 1);
    let c = net.poll().expect("delivery");
    assert_eq!(c.ticket(), t);
    assert_eq!(ledger.receive(c), Ok(ResponseVerdict::Accepted));
    assert_eq!(ledger.outstanding_len(), 0);
}

#[test]
fn partition_withholds_then_heal_delivers_without_loss() {
    let mut net = SimNetwork::new(7);
    let mut ledger = ResponseLedger::new(8);
    let t = send(&mut net, &mut ledger, 1);
    net.set_partitioned(true);
    assert!(net.poll().is_none());
    assert_eq!(ledger.outstanding_len(), 1);
    net.set_partitioned(false);
    assert_eq!(net.poll().map(|c| c.ticket()), Some(t));
}

#[test]
fn delay_holds_exactly_the_configured_polls() {
    let mut net = SimNetwork::new(7);
    let mut ledger = ResponseLedger::new(8);
    net.delay_next(2);
    let t = send(&mut net, &mut ledger, 1);
    assert!(net.poll().is_none());
    assert!(net.poll().is_none());
    assert_eq!(net.poll().map(|c| c.ticket()), Some(t));
}

#[test]
fn duplicate_and_stale_responses_change_nothing() {
    let mut net = SimNetwork::new(7);
    let mut ledger = ResponseLedger::new(8);
    let t = send(&mut net, &mut ledger, 1);
    let c = net.poll().expect("delivery");
    assert_eq!(ledger.receive(c), Ok(ResponseVerdict::Accepted));
    let before = ledger.clone();
    assert!(net.replay_delivered(t));
    let dup = net.poll().expect("replayed");
    assert_eq!(ledger.receive(dup), Ok(ResponseVerdict::Duplicate));
    assert_eq!(ledger, before);

    // A response for a cancelled request is stale, not accepted.
    let u = send(&mut net, &mut ledger, 2);
    assert_eq!(ledger.close(u, CloseReason::Cancelled), Ok(true));
    let late = net.poll().expect("late delivery");
    assert_eq!(late.ticket(), u);
    assert_eq!(ledger.receive(late), Ok(ResponseVerdict::Stale));
    assert_eq!(ledger.close_reason(u), Some(CloseReason::Cancelled));
    assert!(!net.replay_delivered(Ticket::new(999)));
}

#[test]
fn histories_refuse_at_bound_and_leave_state_unchanged() {
    let mut net = SimNetwork::new(7);
    let mut ledger = ResponseLedger::new(2);
    let a = send(&mut net, &mut ledger, 1);
    let b = send(&mut net, &mut ledger, 2);
    let extra = net
        .dispatch(OutboundMessage::new(vec![3]).expect("message"))
        .expect("dispatch");
    let before = ledger.clone();
    assert_eq!(ledger.expect(extra), Err(HistoryFull));
    assert_eq!(ledger, before);

    assert_eq!(ledger.close(a, CloseReason::Quota), Ok(true));
    assert_eq!(ledger.close(b, CloseReason::Timeout), Ok(true));
    ledger.expect(extra).expect("room after closes");
    let before = ledger.clone();
    assert_eq!(
        ledger.close(extra, CloseReason::Cancelled),
        Err(HistoryFull)
    );
    assert_eq!(ledger, before);
}

#[test]
fn pin_never_rolls_back() {
    let mut ledger = ResponseLedger::new(2);
    assert_eq!(ledger.advance_pin(5), Ok(5));
    assert_eq!(ledger.advance_pin(5), Ok(5));
    assert_eq!(ledger.advance_pin(4), Err(5));
    assert_eq!(ledger.pin(), 5);
    assert_eq!(ledger.advance_pin(9), Ok(9));
}

#[test]
fn same_seed_gives_same_delivery_order() {
    let run = |seed| {
        let mut net = SimNetwork::new(seed);
        let mut ledger = ResponseLedger::new(16);
        for b in 0..6 {
            send(&mut net, &mut ledger, b);
        }
        std::iter::from_fn(|| net.poll())
            .map(|c| c.ticket())
            .collect::<Vec<_>>()
    };
    assert_eq!(run(11), run(11));
}
