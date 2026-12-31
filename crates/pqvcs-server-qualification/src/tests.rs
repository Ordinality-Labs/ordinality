use crate::conformance_index::m4_registry_keys;
use crate::decoder_corpus::{
    compile_inventory, decoder_targets, historical_external_coverage, m4_decoder_corpus,
    m4_decoder_corpus_ref, supporting_targets, CORPUS_SCHEMA_VERSION,
};
use crate::feature_qualification::{
    compile_qualification, feature_qualification_plan, m4_feature_qualification,
    m4_feature_qualification_ref, QUALIFICATION_SCHEMA_VERSION,
};
use crate::validation::{ascii_text, valid_case_id, valid_feature_id, valid_test_selector};

#[test]
fn valid_test_selector_enforces_at_least_two_identifier_segments() {
    assert!(!valid_test_selector(""));
    assert!(!valid_test_selector("single"));
    assert!(!valid_test_selector("_single_1"));
    assert!(valid_test_selector("mod_a::test_one"));
    assert!(valid_test_selector("_mod::tests::case_9"));
    assert!(valid_test_selector("a::b::c::d"));
    assert!(!valid_test_selector("::"));
    assert!(!valid_test_selector("a::::b"));
    assert!(!valid_test_selector("::a::b"));
    assert!(!valid_test_selector("a::b::"));
    assert!(!valid_test_selector("a::9starts_with_digit"));
    assert!(!valid_test_selector("a::bad-hyphen"));
    assert!(!valid_test_selector("bad-mod::ok"));
    assert!(!valid_test_selector("a::has space"));
    assert!(!valid_test_selector("a::café"));
}

#[test]
fn ascii_text_and_id_validators_enforce_exact_byte_bounds() {
    assert!(ascii_text(" ~"));
    assert!(!ascii_text("\x1f"));
    assert!(!ascii_text("\x7f"));
    assert!(!ascii_text("é"));

    assert!(valid_feature_id("e5-ordered-attachment"));
    assert!(valid_feature_id("a0-b"));
    assert!(!valid_feature_id(""));
    assert!(!valid_feature_id("0starts-with-digit"));
    assert!(!valid_feature_id("Upper-case"));
    assert!(!valid_feature_id("has_underscore"));

    assert!(valid_case_id("kinds_roundtrip"));
    assert!(valid_case_id("_leading-hyphen_9"));
    assert!(!valid_case_id(""));
    assert!(!valid_case_id("9starts_with_digit"));
    assert!(!valid_case_id("-starts_with_hyphen"));
    assert!(!valid_case_id("Upper_case"));
}

#[test]
fn cached_decoder_corpus_matches_uncached_compilation() {
    let keys = m4_registry_keys();
    let mut targets = decoder_targets();
    targets.extend(supporting_targets());
    let external = historical_external_coverage();
    let uncached = compile_inventory(CORPUS_SCHEMA_VERSION, &keys, &targets, &external).unwrap();
    let first = m4_decoder_corpus_ref().unwrap();
    let second = m4_decoder_corpus_ref().unwrap();
    assert!(std::ptr::eq(first, second));
    assert_eq!(first, &uncached);
    assert_eq!(m4_decoder_corpus().unwrap(), *first);
}

#[test]
fn cached_feature_qualification_matches_uncached_compilation() {
    let uncached =
        compile_qualification(QUALIFICATION_SCHEMA_VERSION, &feature_qualification_plan()).unwrap();
    let first = m4_feature_qualification_ref().unwrap();
    let second = m4_feature_qualification_ref().unwrap();
    assert!(std::ptr::eq(first, second));
    assert_eq!(first, &uncached);
    assert_eq!(m4_feature_qualification().unwrap(), *first);
}
