use crate::conformance_index::m4_registry_keys;
use crate::decoder_corpus::{
    compile_inventory, decoder_targets, historical_external_coverage, m4_decoder_corpus,
    m4_decoder_corpus_ref, supporting_targets, CORPUS_SCHEMA_VERSION,
};
use crate::feature_qualification::{
    compile_qualification, feature_qualification_plan, m4_feature_qualification,
    m4_feature_qualification_ref, QUALIFICATION_SCHEMA_VERSION,
};
use crate::validation::valid_test_selector;

#[test]
fn valid_test_selector_requires_at_least_two_valid_ident_segments() {
    assert!(valid_test_selector("a::b"));
    assert!(valid_test_selector("mod_1::tests::case_2"));
    assert!(valid_test_selector("_a::B9::c_0::d"));

    assert!(!valid_test_selector(""));
    assert!(!valid_test_selector("single"));
    assert!(!valid_test_selector("_single_ident"));
    assert!(!valid_test_selector("::"));
    assert!(!valid_test_selector("a::::b"));
    assert!(!valid_test_selector("::a::b"));
    assert!(!valid_test_selector("a::b::"));
    assert!(!valid_test_selector("a:b"));
    assert!(!valid_test_selector("a:::b"));
    assert!(!valid_test_selector("a::bad-name"));
    assert!(!valid_test_selector("9bad::ok"));
    assert!(!valid_test_selector("a::9bad"));
    assert!(!valid_test_selector("a::b::9bad"));
    assert!(!valid_test_selector("a::b::has space"));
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
