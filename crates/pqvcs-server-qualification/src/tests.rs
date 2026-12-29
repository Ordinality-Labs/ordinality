use crate::conformance_index::m4_registry_keys;
use crate::decoder_corpus::{
    compile_inventory, decoder_targets, historical_external_coverage, m4_decoder_corpus,
    m4_decoder_corpus_ref, supporting_targets, CORPUS_SCHEMA_VERSION,
};
use crate::feature_qualification::{
    compile_qualification, feature_qualification_plan, m4_feature_qualification,
    m4_feature_qualification_ref, QUALIFICATION_SCHEMA_VERSION,
};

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
