use super::*;

#[test]
fn parse_watch_interval_accepts_valid_and_rejects_invalid() {
    assert_eq!(
        parse_watch_interval("500ms").unwrap(),
        Duration::from_millis(500)
    );
    assert_eq!(parse_watch_interval("2s").unwrap(), Duration::from_secs(2));
    assert_eq!(parse_watch_interval("1m").unwrap(), Duration::from_secs(60));
    assert!(parse_watch_interval("5ms").is_err());
    assert!(parse_watch_interval("2h").is_err());
    assert!(parse_watch_interval("bad").is_err());
    assert!(parse_watch_interval("").is_err());
}
