//! Boundary, capacity, expiry-recovery, and scaling tests for `IdentityBoundNonceGuard`.

use pqvcs_hosted_net::HostedScope as WireScope;
use pqvcs_hosted_service::ingress::{IdentityBoundNonceGuard, IngressError, MAX_INGRESS_NONCES};

fn wire_scope(team: u8, repo: u8, target: &str) -> WireScope {
    WireScope::new([team; 16], [repo; 16], [0x33; 16], [0x44; 16], target).unwrap()
}

fn nonce_from_index(index: u64) -> [u8; 16] {
    let mut nonce = [0u8; 16];
    nonce[..8].copy_from_slice(&index.to_be_bytes());
    nonce
}

#[test]
fn m8_ingress_nonce_exact_expiry_boundary() {
    let ws = wire_scope(0x01, 0x02, "refs/heads/main");
    let guard = IdentityBoundNonceGuard::new(16);
    let nonce = nonce_from_index(1);

    assert_eq!(
        guard.redeem("client-a1", "archive", &ws, nonce, 100, 1_000),
        Ok(())
    );
    assert_eq!(guard.active_count(), 1);

    // One millisecond before expiry, the nonce is still active.
    assert_eq!(
        guard.redeem("client-a1", "archive", &ws, nonce, 999, 2_000),
        Err(IngressError::NonceReused)
    );

    // At the exact boundary (now_ms == expires_at_ms), the entry expires and may be re-redeemed.
    assert_eq!(
        guard.redeem("client-a1", "archive", &ws, nonce, 1_000, 2_000),
        Ok(())
    );
    assert_eq!(guard.active_count(), 1);

    // The newly redeemed entry remains active until its new expiry.
    assert_eq!(
        guard.redeem("client-a1", "archive", &ws, nonce, 1_999, 3_000),
        Err(IngressError::NonceReused)
    );
}

#[test]
fn m8_ingress_nonce_capacity_enforcement_and_post_expiry_recovery() {
    let ws = wire_scope(0x01, 0x02, "refs/heads/main");
    let guard = IdentityBoundNonceGuard::new(4);

    // Insert entries with out-of-order expiry timestamps to exercise min-heap ordering.
    assert_eq!(
        guard.redeem(
            "client-a1",
            "archive",
            &ws,
            nonce_from_index(1),
            1_000,
            1_030
        ),
        Ok(())
    );
    assert_eq!(
        guard.redeem(
            "client-a1",
            "archive",
            &ws,
            nonce_from_index(2),
            1_000,
            1_010
        ),
        Ok(())
    );
    assert_eq!(
        guard.redeem(
            "client-a1",
            "archive",
            &ws,
            nonce_from_index(3),
            1_000,
            1_040
        ),
        Ok(())
    );
    assert_eq!(
        guard.redeem(
            "client-a1",
            "archive",
            &ws,
            nonce_from_index(4),
            1_000,
            1_020
        ),
        Ok(())
    );
    assert_eq!(guard.active_count(), 4);

    // Before the earliest expiry (1_010), capacity is exhausted.
    assert_eq!(
        guard.redeem(
            "client-a1",
            "archive",
            &ws,
            nonce_from_index(5),
            1_009,
            2_000
        ),
        Err(IngressError::NonceCapacityExceeded)
    );

    // At 1_010, only nonce 2 expires, freeing exactly one slot.
    assert_eq!(
        guard.redeem(
            "client-a1",
            "archive",
            &ws,
            nonce_from_index(5),
            1_010,
            2_000
        ),
        Ok(())
    );
    assert_eq!(guard.active_count(), 4);
    assert_eq!(
        guard.redeem(
            "client-a1",
            "archive",
            &ws,
            nonce_from_index(6),
            1_010,
            2_000
        ),
        Err(IngressError::NonceCapacityExceeded)
    );

    // Unexpired nonces remain protected against replay.
    for idx in [1, 3, 4, 5] {
        assert_eq!(
            guard.redeem(
                "client-a1",
                "archive",
                &ws,
                nonce_from_index(idx),
                1_010,
                2_000
            ),
            Err(IngressError::NonceReused)
        );
    }

    // After 1_040, nonces 1, 3, and 4 have all expired, freeing three slots.
    for idx in 6..=8 {
        assert_eq!(
            guard.redeem(
                "client-a1",
                "archive",
                &ws,
                nonce_from_index(idx),
                1_040,
                2_000
            ),
            Ok(())
        );
    }
    assert_eq!(guard.active_count(), 4);
    assert_eq!(
        guard.redeem(
            "client-a1",
            "archive",
            &ws,
            nonce_from_index(9),
            1_040,
            2_000
        ),
        Err(IngressError::NonceCapacityExceeded)
    );
}

#[test]
fn m8_ingress_nonce_reredemption_after_expiry_preserves_new_ttl() {
    let ws = wire_scope(0x01, 0x02, "refs/heads/main");
    let guard = IdentityBoundNonceGuard::new(8);
    let nonce_a = nonce_from_index(10);
    let nonce_b = nonce_from_index(20);
    let nonce_c = nonce_from_index(30);

    assert_eq!(
        guard.redeem("client-a1", "archive", &ws, nonce_a, 100, 500),
        Ok(())
    );
    // Re-redeem nonce_a right at expiry with a longer TTL.
    assert_eq!(
        guard.redeem("client-a1", "archive", &ws, nonce_a, 500, 1_500),
        Ok(())
    );
    // Insert and later expire another nonce to trigger pruning.
    assert_eq!(
        guard.redeem("client-a1", "archive", &ws, nonce_b, 600, 700),
        Ok(())
    );
    assert_eq!(
        guard.redeem("client-a1", "archive", &ws, nonce_c, 700, 2_000),
        Ok(())
    );
    assert_eq!(guard.active_count(), 2);

    // nonce_a must still be tracked until 1_500.
    assert_eq!(
        guard.redeem("client-a1", "archive", &ws, nonce_a, 1_499, 2_500),
        Err(IngressError::NonceReused)
    );
    assert_eq!(
        guard.redeem("client-a1", "archive", &ws, nonce_a, 1_500, 2_500),
        Ok(())
    );
}

#[test]
fn m8_ingress_nonce_already_expired_input_pruned_on_next_call() {
    let ws = wire_scope(0x01, 0x02, "refs/heads/main");
    let guard = IdentityBoundNonceGuard::new(4);
    let nonce_a = nonce_from_index(1);
    let nonce_b = nonce_from_index(2);

    // Accepting an entry with expires_at_ms <= now_ms tracks it until the next prune.
    assert_eq!(
        guard.redeem("client-a1", "archive", &ws, nonce_a, 1_000, 1_000),
        Ok(())
    );
    assert_eq!(guard.active_count(), 1);

    // Next redeem at the same timestamp prunes nonce_a first.
    assert_eq!(
        guard.redeem("client-a1", "archive", &ws, nonce_b, 1_000, 2_000),
        Ok(())
    );
    assert_eq!(guard.active_count(), 1);

    // nonce_a is no longer active and can be redeemed again.
    assert_eq!(
        guard.redeem("client-a1", "archive", &ws, nonce_a, 1_000, 2_000),
        Ok(())
    );
    assert_eq!(guard.active_count(), 2);
}

#[test]
fn m8_ingress_nonce_empty_identity_and_zero_capacity() {
    let ws = wire_scope(0x01, 0x02, "refs/heads/main");
    let guard = IdentityBoundNonceGuard::new(0);
    let nonce = nonce_from_index(1);

    assert_eq!(
        guard.redeem("", "archive", &ws, nonce, 100, 1_000),
        Err(IngressError::MissingIdentity)
    );
    assert_eq!(
        guard.redeem("client-a1", "archive", &ws, nonce, 100, 1_000),
        Err(IngressError::NonceCapacityExceeded)
    );
    assert_eq!(guard.active_count(), 0);
}

#[test]
fn m8_ingress_nonce_scales_to_max_capacity_and_recovers() {
    let ws = wire_scope(0x01, 0x02, "refs/heads/main");
    let guard = IdentityBoundNonceGuard::default();

    let base_now = 1_000u64;
    let ttl_ms = 100_000u64;
    for i in 0..MAX_INGRESS_NONCES as u64 {
        let now = base_now + i;
        assert_eq!(
            guard.redeem(
                "client-a1",
                "archive",
                &ws,
                nonce_from_index(i),
                now,
                now + ttl_ms,
            ),
            Ok(())
        );
    }
    assert_eq!(guard.active_count(), MAX_INGRESS_NONCES);

    // Table is at capacity before the earliest entry expires (base_now + ttl_ms = 101_000).
    assert_eq!(
        guard.redeem(
            "client-a1",
            "archive",
            &ws,
            nonce_from_index(MAX_INGRESS_NONCES as u64),
            base_now + ttl_ms - 1,
            base_now + ttl_ms * 2,
        ),
        Err(IngressError::NonceCapacityExceeded)
    );

    // Once all entries expire, a single redeem prunes the entire table and succeeds.
    let after_all_expired = base_now + MAX_INGRESS_NONCES as u64 + ttl_ms;
    assert_eq!(
        guard.redeem(
            "client-a1",
            "archive",
            &ws,
            nonce_from_index(MAX_INGRESS_NONCES as u64),
            after_all_expired,
            after_all_expired + ttl_ms,
        ),
        Ok(())
    );
    assert_eq!(guard.active_count(), 1);
}
