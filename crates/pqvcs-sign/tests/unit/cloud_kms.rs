use pqvcs_sign::cloud_kms::{
    aws_region_from_key_id, compute_aws_sigv4_auth, format_sigv4_timestamps,
};

#[test]
fn aws_sigv4_formats_valid_authorization_header() {
    let (date_stamp, amz_date) = format_sigv4_timestamps(1_767_225_600);
    assert_eq!(date_stamp, "20260101");
    assert_eq!(amz_date, "20260101T000000Z");

    let auth = compute_aws_sigv4_auth(
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        None,
        "us-east-1",
        "kms",
        "kms.us-east-1.amazonaws.com",
        "TrentService.GetPublicKey",
        &amz_date,
        &date_stamp,
        br#"{"KeyId":"alias/release"}"#,
    );
    assert!(auth.starts_with(
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/kms/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature="
    ));
    let sig_hex = auth.rsplit("Signature=").next().unwrap();
    assert_eq!(sig_hex.len(), 64);
}

#[test]
fn aws_region_extracted_from_arn() {
    assert_eq!(
        aws_region_from_key_id("arn:aws:kms:us-west-2:123456789012:key/abcd").as_deref(),
        Some("us-west-2")
    );
    assert_eq!(aws_region_from_key_id("alias/release"), None);
}
