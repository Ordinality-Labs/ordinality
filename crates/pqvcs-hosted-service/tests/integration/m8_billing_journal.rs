//! Integration and regression tests for `BillingStore`'s append-only journal,
//! `RwLock` secondary indexes, atomic compaction, and crash recovery.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_hosted_service::billing::{
    compute_stripe_signature, BillingConfig, BillingError, BillingService, PilotChallengeRequest,
    PilotTrialRequest, PortalAuthRequest, PortalAuthResult, PortalEmailSender,
    StripeCheckoutParams, StripeClient, WebhookOutcome,
};
use pqvcs_hosted_service::license::current_time_ms;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use serde_json::{json, Value};

const TENANT_1: &str = "11111111111111111111111111111111";
const TENANT_2: &str = "22222222222222222222222222222222";

struct MockStripeClient;

impl StripeClient for MockStripeClient {
    fn create_checkout_session(
        &self,
        params: &StripeCheckoutParams,
    ) -> Result<(String, String), BillingError> {
        let sid = format!("cs_test_{}_{}", params.tenant_id_hex, params.quantity);
        Ok((
            sid.clone(),
            format!("https://checkout.stripe.com/c/pay/{sid}"),
        ))
    }

    fn create_billing_portal_session(
        &self,
        customer_id: &str,
        _return_url: &str,
    ) -> Result<String, BillingError> {
        Ok(format!(
            "https://billing.stripe.com/p/session/{customer_id}"
        ))
    }
}

#[derive(Default)]
struct RecordingEmailSender {
    codes: Mutex<Vec<String>>,
}

impl RecordingEmailSender {
    fn take_last_code(&self) -> String {
        self.codes
            .lock()
            .unwrap()
            .pop()
            .expect("expected portal verification code email")
    }
}

impl PortalEmailSender for RecordingEmailSender {
    fn send_portal_challenge(
        &self,
        _to_email: &str,
        _tenant_id_hex: &str,
        verification_code: &str,
        _expires_in_secs: u64,
    ) -> Result<(), BillingError> {
        self.codes
            .lock()
            .unwrap()
            .push(verification_code.to_owned());
        Ok(())
    }
}

fn auth_portal(
    svc: &BillingService<MockStripeClient>,
    emails: &RecordingEmailSender,
    email: &str,
    tenant_id_hex: &str,
    now_secs: u64,
) -> PortalAuthResult {
    svc.request_portal_challenge(email, tenant_id_hex, now_secs)
        .expect("request challenge");
    let code = emails.take_last_code();
    svc.authenticate_portal_owner(
        PortalAuthRequest {
            email: email.to_owned(),
            tenant_id_hex: tenant_id_hex.to_owned(),
            challenge_code: code,
        },
        now_secs,
    )
    .expect("auth")
}

fn ml_dsa_keypair() -> KeyPair {
    KeyPair::generate_exportable(Profile::Strict)
        .expect("strict ML-DSA-87 keygen")
        .0
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-billing-journal-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("mkdir temp dir");
    dir
}

fn journal_path(state_file: &Path) -> PathBuf {
    let mut os = state_file.as_os_str().to_os_string();
    os.push(".journal");
    PathBuf::from(os)
}

fn checkout_webhook_body(
    event_id: &str,
    tenant: &str,
    email: &str,
    customer: &str,
    subscription: &str,
    seats: u64,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": event_id,
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": customer,
                "subscription": subscription,
                "customer_email": email,
                "metadata": {
                    "tenant_id_hex": tenant,
                    "max_seats": seats.to_string(),
                    "max_repos": "25"
                }
            }
        }
    }))
    .expect("encode checkout webhook")
}

fn invoice_paid_webhook_body(
    event_id: &str,
    customer: &str,
    subscription: &str,
    period_end_secs: u64,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": event_id,
        "type": "invoice.paid",
        "data": {
            "object": {
                "customer": customer,
                "subscription": subscription,
                "lines": { "data": [{ "period": { "end": period_end_secs } }] }
            }
        }
    }))
    .expect("encode invoice webhook")
}

fn seed_snapshot(path: &Path, count: usize) {
    let sample_text = "x".repeat(6500);
    let mut customers = Vec::with_capacity(count);
    let mut licenses = Vec::with_capacity(count);
    let mut processed = serde_json::Map::with_capacity(count);
    for i in 0..count {
        let tenant = format!("{:032x}", i + 1);
        let lic_id = format!("lic_team_{:06}", i + 1);
        processed.insert(format!("evt_seed_{i:06}"), json!(lic_id));
        customers.push(json!({
            "tenant_id_hex": tenant,
            "billing_email": format!("owner{i}@acme.example"),
            "stripe_customer_id": format!("cus_{i:06}"),
            "stripe_subscription_id": format!("sub_{i:06}"),
            "tier": "team",
            "max_seats": 10,
            "max_repos": 10,
            "latest_license_id": lic_id,
        }));
        licenses.push(json!({
            "license_id": lic_id,
            "tenant_id_hex": tenant,
            "billing_email": format!("owner{i}@acme.example"),
            "tier": "team",
            "max_seats": 10,
            "max_repos": 10,
            "issued_at_ms": 1_700_000_000_000u64 + i as u64,
            "expires_at_ms": 1_731_536_000_000u64 + i as u64,
            "source_event": "checkout.session.completed",
            "license_text": sample_text,
        }));
    }
    let payload = json!({
        "schema": "pqvcs/billing-state/v1",
        "next_seq": count as u64,
        "processed_events": processed,
        "pilot_by_email_ms": {},
        "pilot_by_tenant_ms": {},
        "customers": customers,
        "licenses": licenses,
    });
    fs::write(path, serde_json::to_vec(&payload).expect("encode snapshot")).expect("write seed");
}

#[test]
fn journal_append_is_o1_and_does_not_rewrite_snapshot_per_write() {
    let dir = unique_temp_dir("o1-append");
    let state_file = dir.join("billing-state.json");
    let jpath = journal_path(&state_file);
    seed_snapshot(&state_file, 1_000);
    let snapshot_len_before = fs::metadata(&state_file).expect("snapshot meta").len();
    assert!(snapshot_len_before > 5_000_000);

    let mut cfg = BillingConfig::new("whsec_o1", "price_o1", "portal_o1");
    cfg.state_file = Some(state_file.clone());
    let svc = BillingService::new(cfg, ml_dsa_keypair(), MockStripeClient).expect("open store");

    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;
    for i in 0..5u64 {
        let body = invoice_paid_webhook_body(
            &format!("evt_o1_{i}"),
            &format!("cus_{:06}", i + 1),
            &format!("sub_{:06}", i + 1),
            now_secs + 365 * 86400,
        );
        let sig = compute_stripe_signature("whsec_o1", now_secs, &body);
        let out = svc
            .handle_stripe_webhook(&sig, &body, now_ms + i)
            .expect("process invoice");
        assert!(matches!(out, WebhookOutcome::Issued(_)));
    }

    let snapshot_len_after = fs::metadata(&state_file).expect("snapshot meta").len();
    assert_eq!(snapshot_len_before, snapshot_len_after);

    let journal_bytes = fs::read(&jpath).expect("read journal");
    let lines: Vec<&[u8]> = journal_bytes
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(lines.len(), 5);
    let avg_bytes_per_write = journal_bytes.len() / 5;
    assert!(
        avg_bytes_per_write < 32 * 1024,
        "expected O(1) journal write (< 32 KiB), got {avg_bytes_per_write} bytes"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&jpath)
            .expect("journal meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "journal file must have 0o600 permissions");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn failed_disk_write_does_not_mutate_in_memory_state() {
    let dir = unique_temp_dir("failed-write");
    let state_file = dir.join("billing-state.json");
    let jpath = journal_path(&state_file);
    fs::create_dir_all(&jpath).expect("create blocking dir at journal path");

    let mut cfg = BillingConfig::new("whsec_fail", "price_fail", "portal_fail");
    cfg.state_file = Some(state_file);
    let emails = Arc::new(RecordingEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg,
        ml_dsa_keypair(),
        MockStripeClient,
        Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
    )
    .expect("open store");
    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;

    svc.request_pilot_challenge(
        PilotChallengeRequest {
            work_email: "ops@acme.example".to_owned(),
            tenant_id_hex: TENANT_1.to_owned(),
            organization: "Acme".to_owned(),
        },
        now_secs,
    )
    .expect("pilot challenge");
    let code1 = emails.take_last_code();
    let pilot_err = svc.issue_pilot_license(
        PilotTrialRequest {
            work_email: "ops@acme.example".to_owned(),
            tenant_id_hex: TENANT_1.to_owned(),
            max_seats: 10,
            max_repos: 10,
            organization: "Acme".to_owned(),
            challenge_code: code1,
        },
        now_ms,
    );
    assert!(matches!(pilot_err, Err(BillingError::Upstream(_))));

    let webhook_body = checkout_webhook_body(
        "evt_fail_001",
        TENANT_2,
        "lead@beta.example",
        "cus_beta_1",
        "sub_beta_1",
        15,
    );
    let sig = compute_stripe_signature("whsec_fail", now_secs, &webhook_body);
    let webhook_err = svc.handle_stripe_webhook(&sig, &webhook_body, now_ms);
    assert!(matches!(webhook_err, Err(BillingError::Upstream(_))));

    assert!(matches!(
        svc.authenticate_portal_owner(
            PortalAuthRequest {
                email: "ops@acme.example".to_owned(),
                tenant_id_hex: TENANT_1.to_owned(),
                challenge_code: "00000000000000000000000000000000".to_owned(),
            },
            now_secs,
        ),
        Err(BillingError::Unauthorized(_))
    ));
    assert!(matches!(
        svc.authenticate_portal_owner(
            PortalAuthRequest {
                email: "lead@beta.example".to_owned(),
                tenant_id_hex: TENANT_2.to_owned(),
                challenge_code: "00000000000000000000000000000000".to_owned(),
            },
            now_secs,
        ),
        Err(BillingError::Unauthorized(_))
    ));

    fs::remove_dir(&jpath).expect("remove blocking dir");
    svc.request_pilot_challenge(
        PilotChallengeRequest {
            work_email: "ops@acme.example".to_owned(),
            tenant_id_hex: TENANT_1.to_owned(),
            organization: "Acme".to_owned(),
        },
        (now_ms + 1000) / 1000,
    )
    .expect("pilot challenge retry");
    let code2 = emails.take_last_code();
    svc.issue_pilot_license(
        PilotTrialRequest {
            work_email: "ops@acme.example".to_owned(),
            tenant_id_hex: TENANT_1.to_owned(),
            max_seats: 10,
            max_repos: 10,
            organization: "Acme".to_owned(),
            challenge_code: code2,
        },
        now_ms + 1000,
    )
    .expect("pilot retry succeeds after disk recovery");
    let outcome = svc
        .handle_stripe_webhook(&sig, &webhook_body, now_ms + 2000)
        .expect("webhook retry succeeds after disk recovery");
    assert!(matches!(outcome, WebhookOutcome::Issued(_)));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compaction_writes_compact_v1_snapshot_and_truncates_journal() {
    let dir = unique_temp_dir("compaction");
    let state_file = dir.join("billing-state.json");
    let jpath = journal_path(&state_file);

    let mut cfg = BillingConfig::new("whsec_cmp", "price_cmp", "portal_cmp");
    cfg.state_file = Some(state_file.clone());
    cfg.journal_compact_entries = 3;
    cfg.journal_compact_bytes = 0;
    let svc = BillingService::new(cfg, ml_dsa_keypair(), MockStripeClient).expect("open store");
    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;

    for i in 0..2u64 {
        let tenant = format!("{:032x}", i + 10);
        let body = checkout_webhook_body(
            &format!("evt_cmp_{i}"),
            &tenant,
            &format!("u{i}@acme.example"),
            &format!("cus_cmp_{i}"),
            &format!("sub_cmp_{i}"),
            10,
        );
        let sig = compute_stripe_signature("whsec_cmp", now_secs, &body);
        svc.handle_stripe_webhook(&sig, &body, now_ms + i)
            .expect("issue before compaction");
    }
    assert!(!state_file.exists());
    assert!(fs::metadata(&jpath).expect("journal").len() > 0);

    let body3 = checkout_webhook_body(
        "evt_cmp_2",
        &format!("{:032x}", 12u64),
        "u2@acme.example",
        "cus_cmp_2",
        "sub_cmp_2",
        10,
    );
    let sig3 = compute_stripe_signature("whsec_cmp", now_secs, &body3);
    svc.handle_stripe_webhook(&sig3, &body3, now_ms + 2)
        .expect("3rd write triggers compaction");

    assert!(state_file.is_file());
    assert_eq!(fs::metadata(&jpath).expect("truncated journal").len(), 0);
    let snap_bytes = fs::read(&state_file).expect("read snapshot");
    assert!(
        !snap_bytes.contains(&b'\n'),
        "compacted snapshot must use compact JSON"
    );
    let snap_val: Value = serde_json::from_slice(&snap_bytes).expect("parse snapshot");
    assert_eq!(snap_val["schema"], "pqvcs/billing-state/v1");
    assert_eq!(snap_val["licenses"].as_array().expect("licenses").len(), 3);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&state_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&jpath).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn restart_recovery_from_snapshot_only_journal_only_and_truncated_tail() {
    let dir = unique_temp_dir("recovery");
    let state_file = dir.join("billing-state.json");
    let jpath = journal_path(&state_file);
    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;

    let mut cfg = BillingConfig::new("whsec_rec", "price_rec", "portal_rec");
    cfg.state_file = Some(state_file.clone());
    cfg.journal_compact_entries = 100;
    let emails_init = Arc::new(RecordingEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg.clone(),
        ml_dsa_keypair(),
        MockStripeClient,
        Arc::clone(&emails_init) as Arc<dyn PortalEmailSender>,
    )
    .expect("open");

    svc.request_pilot_challenge(
        PilotChallengeRequest {
            work_email: "pilot@acme.example".to_owned(),
            tenant_id_hex: TENANT_1.to_owned(),
            organization: "Acme".to_owned(),
        },
        now_secs,
    )
    .expect("pilot challenge");
    let pilot_code = emails_init.take_last_code();
    let pilot = svc
        .issue_pilot_license(
            PilotTrialRequest {
                work_email: "pilot@acme.example".to_owned(),
                tenant_id_hex: TENANT_1.to_owned(),
                max_seats: 5,
                max_repos: 5,
                organization: "Acme".to_owned(),
                challenge_code: pilot_code,
            },
            now_ms,
        )
        .expect("issue pilot");
    let checkout_body = checkout_webhook_body(
        "evt_rec_1",
        TENANT_2,
        "team@beta.example",
        "cus_rec_1",
        "sub_rec_1",
        20,
    );
    let checkout_sig = compute_stripe_signature("whsec_rec", now_secs, &checkout_body);
    let team_lic = match svc
        .handle_stripe_webhook(&checkout_sig, &checkout_body, now_ms + 1000)
        .expect("issue team")
    {
        WebhookOutcome::Issued(rec) => rec,
        other => panic!("expected Issued, got {other:?}"),
    };
    assert!(!state_file.exists());
    drop(svc);

    // 1. Journal-only recovery.
    let emails_journal = Arc::new(RecordingEmailSender::default());
    let svc_journal = BillingService::with_email_sender(
        cfg.clone(),
        ml_dsa_keypair(),
        MockStripeClient,
        Arc::clone(&emails_journal) as Arc<dyn PortalEmailSender>,
    )
    .expect("reopen");
    assert!(matches!(
        svc_journal.issue_pilot_license(
            PilotTrialRequest {
                work_email: "pilot@acme.example".to_owned(),
                tenant_id_hex: TENANT_1.to_owned(),
                max_seats: 5,
                max_repos: 5,
                organization: "Acme".to_owned(),
                challenge_code: "00000000000000000000000000000000".to_owned(),
            },
            now_ms + 2000,
        ),
        Err(BillingError::RateLimited(_))
    ));
    assert_eq!(
        svc_journal
            .handle_stripe_webhook(&checkout_sig, &checkout_body, now_ms + 2000)
            .expect("idempotent after journal-only restart"),
        WebhookOutcome::Duplicate {
            event_id: "evt_rec_1".to_owned(),
            license_id: team_lic.license_id,
        }
    );
    let auth1 = auth_portal(
        &svc_journal,
        &emails_journal,
        "pilot@acme.example",
        TENANT_1,
        now_secs,
    );
    let list1 = svc_journal
        .list_portal_licenses(&auth1.access_token, now_secs)
        .expect("list tenant 1");
    assert_eq!(list1.len(), 1);
    assert_eq!(list1[0].license_id, pilot.license_id);
    drop(svc_journal);

    // 2. Compact to snapshot, remove journal, verify snapshot-only recovery.
    let mut compact_cfg = cfg.clone();
    compact_cfg.journal_compact_entries = 1;
    let svc_compact =
        BillingService::new(compact_cfg, ml_dsa_keypair(), MockStripeClient).expect("open compact");
    let renew_body = invoice_paid_webhook_body(
        "evt_rec_2",
        "cus_rec_1",
        "sub_rec_1",
        now_secs + 400 * 86400,
    );
    let renew_sig = compute_stripe_signature("whsec_rec", now_secs, &renew_body);
    svc_compact
        .handle_stripe_webhook(&renew_sig, &renew_body, now_ms + 3000)
        .expect("renew triggers compaction");
    drop(svc_compact);

    let _ = fs::remove_file(&jpath);
    let emails_snap = Arc::new(RecordingEmailSender::default());
    let svc_snap = BillingService::with_email_sender(
        cfg.clone(),
        ml_dsa_keypair(),
        MockStripeClient,
        Arc::clone(&emails_snap) as Arc<dyn PortalEmailSender>,
    )
    .expect("open snap");
    let auth2 = auth_portal(
        &svc_snap,
        &emails_snap,
        "team@beta.example",
        TENANT_2,
        now_secs,
    );
    assert_eq!(
        svc_snap
            .list_portal_licenses(&auth2.access_token, now_secs)
            .expect("list tenant 2")
            .len(),
        2
    );

    // 3. Snapshot + journal + simulated truncated trailing line after unclean shutdown.
    let renew2_body = invoice_paid_webhook_body(
        "evt_rec_3",
        "cus_rec_1",
        "sub_rec_1",
        now_secs + 500 * 86400,
    );
    let renew2_sig = compute_stripe_signature("whsec_rec", now_secs, &renew2_body);
    svc_snap
        .handle_stripe_webhook(&renew2_sig, &renew2_body, now_ms + 4000)
        .expect("append on top of snapshot");
    drop(svc_snap);

    let mut jfile = OpenOptions::new()
        .append(true)
        .open(&jpath)
        .expect("open journal for partial tail");
    jfile
        .write_all(br#"{"type":"stripe_issuance","next_seq":999,"event_id":"evt_partial"#)
        .expect("write partial line");
    drop(jfile);

    let svc_repaired =
        BillingService::new(cfg.clone(), ml_dsa_keypair(), MockStripeClient).expect("reopen");
    assert_eq!(
        svc_repaired
            .list_portal_licenses(&auth2.access_token, now_secs)
            .expect("list after truncated tail recovery")
            .len(),
        3
    );

    let renew3_body = invoice_paid_webhook_body(
        "evt_rec_4",
        "cus_rec_1",
        "sub_rec_1",
        now_secs + 600 * 86400,
    );
    let renew3_sig = compute_stripe_signature("whsec_rec", now_secs, &renew3_body);
    svc_repaired
        .handle_stripe_webhook(&renew3_sig, &renew3_body, now_ms + 5000)
        .expect("write after repair");
    drop(svc_repaired);

    let svc_final =
        BillingService::new(cfg, ml_dsa_keypair(), MockStripeClient).expect("reopen final");
    assert_eq!(
        svc_final
            .list_portal_licenses(&auth2.access_token, now_secs)
            .expect("list final")
            .len(),
        4
    );

    let _ = fs::remove_dir_all(&dir);
}
