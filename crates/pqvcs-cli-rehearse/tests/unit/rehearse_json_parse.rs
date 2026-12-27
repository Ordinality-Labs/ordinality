use pqvcs_cli_rehearse::rehearse::json_parse::parse;

#[test]
fn parses_nested_objects_arrays_and_escapes() {
    let val = parse(r#"{"a":true,"b":null,"c":[0,42,"hi\n\u0041"]}"#).unwrap();
    let obj = val.as_object().unwrap();
    assert_eq!(obj["a"].as_bool(), Some(true));
    assert_eq!(obj["b"].as_opt_str(), Some(None));
    let arr = obj["c"].as_array().unwrap();
    assert_eq!(arr[0].as_u64(), Some(0));
    assert_eq!(arr[1].as_u64(), Some(42));
    assert_eq!(arr[2].as_str(), Some("hi\nA"));
}

#[test]
fn rejects_duplicate_keys_and_trailing_garbage() {
    assert!(parse(r#"{"a":1,"a":2}"#).is_err());
    assert!(parse(r#"{"a":1} trailing"#).is_err());
    assert!(parse(r#"{"a":01}"#).is_err());
}
