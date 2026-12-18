//! Stable `ordinality.cli.v1` JSON envelope tests for all `pqvcs-sign`
//! entry points (`--version`, `keygen`, `key`, `sign`, `verify`, `inspect`,
//! `setup-ci`).

use crate::common::Tool;

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn extract_json_string<'a>(json: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle).unwrap_or_else(|| {
        panic!("missing {needle} in {json}");
    }) + needle.len();
    let rest = &json[start..];
    let end = rest.find('"').unwrap();
    &rest[..end]
}

#[test]
fn version_json_envelope_and_usage_guard() {
    let tool = Tool::new("json-version");
    let out = tool.run(["--version", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(out.stderr.is_empty(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"Ordinality\",\"binary\":\"pqvcs-sign\",\"version\":\""
        ),
        "{text}"
    );
    assert!(text.contains("\"package\":\"pqvcs-sign\""), "{text}");
    assert!(text.contains("\"build_kind\":\""), "{text}");
    assert!(text.contains("\"algorithm\":\""), "{text}");
    assert!(text.ends_with("}}\n"), "{text}");

    // --json without --version or subcommand is a usage error (exit 2).
    let bad = tool.run(["--json"]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(bad.stdout.is_empty());
}

#[test]
fn keygen_and_key_json_envelopes_and_errors() {
    let tool = Tool::new("json-key");
    let key_file = tool.dir().join("ci-key");
    let key_file_s = key_file.to_str().unwrap();

    // keygen --json succeeds
    let keygen = tool.run(["keygen", "--out", key_file_s, "--json"]);
    assert_eq!(keygen.status.code(), Some(0), "{}", stderr(&keygen));
    assert!(keygen.stderr.is_empty(), "{}", stderr(&keygen));
    let keygen_out = stdout(&keygen);
    assert!(
        keygen_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"keygen\",\"ok\":true,\"data\":{"
        ),
        "{keygen_out}"
    );
    let key_id = extract_json_string(&keygen_out, "key_id").to_owned();
    assert_eq!(key_id.len(), 96, "{keygen_out}");
    assert!(
        keygen_out.contains("\"profile\":\"default\""),
        "{keygen_out}"
    );

    // keygen again on existing path -> key_store error envelope on stderr
    let keygen_dup = tool.run(["keygen", "--out", key_file_s, "--json"]);
    assert_eq!(keygen_dup.status.code(), Some(1));
    assert!(keygen_dup.stdout.is_empty());
    let dup_err = stderr(&keygen_dup);
    assert!(
        dup_err.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"keygen\",\"ok\":false,\"error\":{\"kind\":\"key_store\","
        ),
        "{dup_err}"
    );
    assert!(dup_err.ends_with("}}\n"), "{dup_err}");

    // key --key-file --json
    let key = tool.run(["key", "--key-file", key_file_s, "--json"]);
    assert_eq!(key.status.code(), Some(0), "{}", stderr(&key));
    assert!(key.stderr.is_empty(), "{}", stderr(&key));
    let key_out = stdout(&key);
    assert_eq!(extract_json_string(&key_out, "key_id"), key_id);
    assert!(key_out.contains("\"source\":\"key_file\""), "{key_out}");
    assert!(key_out.contains("\"created\":false"), "{key_out}");

    // key --json with laptop key (created=true then created=false)
    let laptop1 = tool.run(["key", "--json"]);
    assert_eq!(laptop1.status.code(), Some(0), "{}", stderr(&laptop1));
    assert!(laptop1.stderr.is_empty(), "{}", stderr(&laptop1));
    let laptop1_out = stdout(&laptop1);
    assert!(
        laptop1_out.contains("\"source\":\"laptop_key\"")
            && laptop1_out.contains("\"created\":true"),
        "{laptop1_out}"
    );

    let laptop2 = tool.run(["key", "--json"]);
    assert_eq!(laptop2.status.code(), Some(0), "{}", stderr(&laptop2));
    assert!(laptop2.stderr.is_empty(), "{}", stderr(&laptop2));
    let laptop2_out = stdout(&laptop2);
    assert!(
        laptop2_out.contains("\"source\":\"laptop_key\"")
            && laptop2_out.contains("\"created\":false"),
        "{laptop2_out}"
    );

    // key --json with CI=1 and fresh dir -> ci_needs_key JSON error envelope
    let ci_tool = Tool::new("json-ci-needs-key");
    let mut ci_cmd = ci_tool.command(["key", "--json"]);
    ci_cmd.env("CI", "1");
    let ci_out = ci_cmd.output().unwrap();
    assert_eq!(ci_out.status.code(), Some(1));
    assert!(ci_out.stdout.is_empty());
    let ci_err = stderr(&ci_out);
    assert!(
        ci_err.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"key\",\"ok\":false,\"error\":{\"kind\":\"ci_needs_key\","
        ),
        "{ci_err}"
    );

    // profile mismatch -> profile_fixed JSON error envelope
    let prof_err = tool.run([
        "key",
        "--key-file",
        key_file_s,
        "--profile",
        "strict",
        "--json",
    ]);
    assert_eq!(prof_err.status.code(), Some(1));
    assert!(prof_err.stdout.is_empty());
    assert!(
        stderr(&prof_err)
            .contains("\"command\":\"key\",\"ok\":false,\"error\":{\"kind\":\"profile_fixed\","),
        "{}",
        stderr(&prof_err)
    );
}

#[test]
fn sign_verify_and_inspect_json_envelopes_and_typed_errors() {
    let tool = Tool::new("json-sign-verify");
    let key_file = tool.dir().join("key");
    let key_s = key_file.to_str().unwrap();
    let keygen = tool.run(["keygen", "--out", key_s, "--json"]);
    assert_eq!(keygen.status.code(), Some(0), "{}", stderr(&keygen));
    let key_id = extract_json_string(&stdout(&keygen), "key_id").to_owned();

    let a = tool.dir().join("a.bin");
    let b = tool.dir().join("b.bin");
    std::fs::write(&a, b"alpha").unwrap();
    std::fs::write(&b, b"beta").unwrap();

    // sign --json batch
    let sign = tool.run([
        "sign",
        "--key-file",
        key_s,
        "--tag",
        "v1.2.3",
        "--json",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
    ]);
    assert_eq!(sign.status.code(), Some(0), "{}", stderr(&sign));
    assert!(sign.stderr.is_empty(), "{}", stderr(&sign));
    let sign_out = stdout(&sign);
    assert!(
        sign_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"sign\",\"ok\":true,\"data\":{"
        ),
        "{sign_out}"
    );
    assert_eq!(extract_json_string(&sign_out, "key_id"), key_id);
    assert!(sign_out.contains("a.bin.pqsig"), "{sign_out}");
    assert!(sign_out.contains("b.bin.pqsig"), "{sign_out}");

    // sign again without --force -> output_exists JSON error envelope
    let dup = tool.run(["sign", "--key-file", key_s, "--json", a.to_str().unwrap()]);
    assert_eq!(dup.status.code(), Some(1));
    assert!(dup.stdout.is_empty());
    assert!(
        stderr(&dup)
            .contains("\"command\":\"sign\",\"ok\":false,\"error\":{\"kind\":\"output_exists\","),
        "{}",
        stderr(&dup)
    );

    // verify --json succeeds with structured claims
    let verify = tool.run([
        "verify",
        a.to_str().unwrap(),
        "--key",
        &key_id,
        "--tag",
        "v1.2.3",
        "--json",
    ]);
    assert_eq!(verify.status.code(), Some(0), "{}", stderr(&verify));
    assert!(verify.stderr.is_empty(), "{}", stderr(&verify));
    let verify_out = stdout(&verify);
    assert!(
        verify_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"verify\",\"ok\":true,\"data\":{"
        ),
        "{verify_out}"
    );
    assert!(verify_out.contains("\"tag\":\"v1.2.3\""), "{verify_out}");
    assert!(verify_out.contains("\"statement_id\":\""), "{verify_out}");

    // verify --json typed ArtifactError kinds: tag_mismatch, key_not_pinned, digest_mismatch
    let bad_tag = tool.run([
        "verify",
        a.to_str().unwrap(),
        "--key",
        &key_id,
        "--tag",
        "v9.9.9",
        "--json",
    ]);
    assert_eq!(bad_tag.status.code(), Some(1));
    assert!(bad_tag.stdout.is_empty());
    assert!(
        stderr(&bad_tag)
            .contains("\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"tag_mismatch\","),
        "{}",
        stderr(&bad_tag)
    );

    let wrong_key = "0".repeat(96);
    let bad_key = tool.run(["verify", a.to_str().unwrap(), "--key", &wrong_key, "--json"]);
    assert_eq!(bad_key.status.code(), Some(1));
    assert!(
        stderr(&bad_key).contains(
            "\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"key_not_pinned\","
        ),
        "{}",
        stderr(&bad_key)
    );

    // inspect --json succeeds
    let sig_a = tool.dir().join("a.bin.pqsig");
    let inspect = tool.run(["inspect", sig_a.to_str().unwrap(), "--json"]);
    assert_eq!(inspect.status.code(), Some(0), "{}", stderr(&inspect));
    assert!(inspect.stderr.is_empty(), "{}", stderr(&inspect));
    let inspect_out = stdout(&inspect);
    assert!(
        inspect_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"inspect\",\"ok\":true,\"data\":{\"verified\":false,"
        ),
        "{inspect_out}"
    );
    assert!(inspect_out.contains("\"length\":5"), "{inspect_out}");

    // inspect malformed signature -> malformed_signature JSON error envelope
    let bad_sig = tool.dir().join("bad.pqsig");
    std::fs::write(&bad_sig, b"not a valid signature").unwrap();
    let inspect_err = tool.run(["inspect", bad_sig.to_str().unwrap(), "--json"]);
    assert_eq!(inspect_err.status.code(), Some(1));
    assert!(inspect_err.stdout.is_empty());
    assert!(
        stderr(&inspect_err).contains(
            "\"command\":\"inspect\",\"ok\":false,\"error\":{\"kind\":\"malformed_signature\","
        ),
        "{}",
        stderr(&inspect_err)
    );

    // Tamper with a.bin -> digest_mismatch
    std::fs::write(&a, b"tampered").unwrap();
    let bad_digest = tool.run(["verify", a.to_str().unwrap(), "--key", &key_id, "--json"]);
    assert_eq!(bad_digest.status.code(), Some(1));
    assert!(
        stderr(&bad_digest).contains(
            "\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"length_mismatch\","
        ) || stderr(&bad_digest).contains(
            "\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"digest_mismatch\","
        ),
        "{}",
        stderr(&bad_digest)
    );
}

#[cfg(unix)]
#[test]
fn sign_json_mid_batch_failure_emits_partial_batch_details() {
    use std::os::unix::fs::PermissionsExt;

    let tool = Tool::new("json-sign-partial");
    let key_file = tool.dir().join("key");
    let key_s = key_file.to_str().unwrap();
    let keygen = tool.run(["keygen", "--out", key_s, "--json"]);
    assert_eq!(keygen.status.code(), Some(0), "{}", stderr(&keygen));

    let dir_ok = tool.dir().join("ok");
    let dir_ro = tool.dir().join("ro");
    std::fs::create_dir_all(&dir_ok).unwrap();
    std::fs::create_dir_all(&dir_ro).unwrap();
    let f1 = dir_ok.join("one.bin");
    let f2 = dir_ro.join("two.bin");
    let f3 = dir_ok.join("three.bin");
    std::fs::write(&f1, b"111").unwrap();
    std::fs::write(&f2, b"222").unwrap();
    std::fs::write(&f3, b"333").unwrap();

    // Make dir_ro read-only so plan() succeeds (metadata + canonicalize work)
    // but creating the temp .pqsig file for f2 fails mid-batch after f1 succeeded.
    std::fs::set_permissions(&dir_ro, std::fs::Permissions::from_mode(0o555)).unwrap();

    let out = tool.run([
        "sign",
        "--key-file",
        key_s,
        "--json",
        f1.to_str().unwrap(),
        f2.to_str().unwrap(),
        f3.to_str().unwrap(),
    ]);

    // Restore permissions so TestDir drop can clean up cleanly.
    std::fs::set_permissions(&dir_ro, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "{}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"sign\",\"ok\":false,\"error\":{\"kind\":\"io_error\","
        ),
        "{err}"
    );
    assert!(err.contains("\"details\":{"), "{err}");
    assert!(err.contains("\"failed_file\":\""), "{err}");
    assert!(err.contains("two.bin"), "{err}");
    assert!(err.contains("\"signed\":[{\"file\":\""), "{err}");
    assert!(err.contains("one.bin.pqsig"), "{err}");
    assert!(err.contains("\"uncertain\":[]"), "{err}");
    assert!(err.contains("\"not_signed\":["), "{err}");
    assert!(err.contains("three.bin"), "{err}");
    assert!(err.ends_with("}}}\n"), "{err}");
}

#[test]
fn setup_ci_rejects_print_secret_with_json_and_prints_no_secret() {
    let tool = Tool::new("json-setup-ci-guard");
    let out = tool.run([
        "setup-ci",
        "--repo",
        "octo-org/octo-repo",
        "--print-secret",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty(), "{}", stdout(&out));
    let err = stderr(&out);
    assert!(!err.contains("pqvcs-key-v1:"), "secret leaked: {err}");
    assert!(
        err.contains("--json") || err.contains("--print-secret"),
        "{err}"
    );
}

#[cfg(unix)]
#[test]
fn setup_ci_json_success_and_secret_exists_error() {
    use crate::common::StandInGh;

    let tool = Tool::new("json-setup-ci");
    let gh = StandInGh::install(tool.dir());

    let mut cmd = tool.command(["setup-ci", "--repo", "octo-org/octo-repo", "--json"]);
    gh.apply(&mut cmd);
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(out.stderr.is_empty(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"setup-ci\",\"ok\":true,\"data\":{"
        ),
        "{text}"
    );
    assert!(text.contains("\"repo\":\"octo-org/octo-repo\""), "{text}");
    assert!(
        text.contains("\"secret_name\":\"PQVCS_SIGNING_KEY\""),
        "{text}"
    );
    assert!(text.contains("\"replaced\":false"), "{text}");

    // When secret already exists and --replace is omitted -> secret_exists JSON error envelope
    let mut exists_cmd = tool.command(["setup-ci", "--repo", "octo-org/octo-repo", "--json"]);
    gh.apply(&mut exists_cmd);
    exists_cmd.env("STAND_IN_GH_SECRETS", "PQVCS_SIGNING_KEY");
    let exists_out = exists_cmd.output().unwrap();
    assert_eq!(exists_out.status.code(), Some(1));
    assert!(exists_out.stdout.is_empty());
    assert!(
        stderr(&exists_out).contains(
            "\"command\":\"setup-ci\",\"ok\":false,\"error\":{\"kind\":\"secret_exists\","
        ),
        "{}",
        stderr(&exists_out)
    );
}
