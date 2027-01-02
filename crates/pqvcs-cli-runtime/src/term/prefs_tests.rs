use std::path::PathBuf;

use super::*;
use crate::env::EnvGuard;

#[test]
fn ui_preferences_precedence_for_color_pager_and_time() {
    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");
    env.remove("CLICOLOR_FORCE");
    env.remove("ORD_PAGER");
    env.remove("PAGER");

    // ui.color = never disables color on TTY, overridden by --color always, --color auto, and CLICOLOR_FORCE.
    let never_color = UiPreferences {
        color: Some(ColorChoice::Never),
        ..UiPreferences::default()
    };
    assert!(
        !Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &never_color,
            true,
        )
        .color
    );
    assert!(
        Presentation::resolve_with_tty_and_prefs(
            Some(ColorChoice::Always),
            false,
            None,
            false,
            Verbosity::Normal,
            &never_color,
            false,
        )
        .color
    );
    assert!(
        Presentation::resolve_with_tty_and_prefs(
            Some(ColorChoice::Auto),
            false,
            None,
            false,
            Verbosity::Normal,
            &never_color,
            true,
        )
        .color
    );
    env.set("CLICOLOR_FORCE", "1");
    assert!(
        Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &never_color,
            true,
        )
        .color
    );
    env.remove("CLICOLOR_FORCE");

    // ui.color = always enables color even on non-TTY, overridden by NO_COLOR, TERM=dumb, --color never, --color auto, and --json.
    let always_color = UiPreferences {
        color: Some(ColorChoice::Always),
        ..UiPreferences::default()
    };
    assert!(
        Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &always_color,
            false,
        )
        .color
    );
    assert!(
        !Presentation::resolve_with_tty_and_prefs(
            Some(ColorChoice::Auto),
            false,
            None,
            false,
            Verbosity::Normal,
            &always_color,
            false,
        )
        .color
    );
    env.set("NO_COLOR", "1");
    assert!(
        !Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &always_color,
            true,
        )
        .color
    );
    env.remove("NO_COLOR");
    env.set("TERM", "dumb");
    assert!(
        !Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &always_color,
            true,
        )
        .color
    );
    env.remove("TERM");

    // ui.pager = never disables paging on TTY unless ORD_PAGER/PAGER overrides it.
    let never_pager = UiPreferences {
        pager: Some("never".to_owned()),
        ..UiPreferences::default()
    };
    assert!(
        !Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &never_pager,
            true,
        )
        .pager
    );
    assert_eq!(resolve_pager_command(Some("never")), None);
    env.set("ORD_PAGER", "cat");
    assert!(
        Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &never_pager,
            true,
        )
        .pager
    );
    assert_eq!(
        resolve_pager_command(Some("never")),
        Some((PathBuf::from("cat"), Vec::new()))
    );
    env.remove("ORD_PAGER");

    // Custom ui.pager command runs when ORD_PAGER and PAGER are unset, and ORD_PAGER="" disables it.
    assert_eq!(
        resolve_pager_command(Some("less -R")),
        Some((PathBuf::from("less"), vec!["-R".to_owned()]))
    );
    env.set("PAGER", "more");
    assert_eq!(
        resolve_pager_command(Some("less -R")),
        Some((PathBuf::from("more"), Vec::new()))
    );
    env.set("ORD_PAGER", "");
    assert_eq!(resolve_pager_command(Some("less -R")), None);
    env.remove("ORD_PAGER");
    env.remove("PAGER");

    // ui.time controls timestamp format when --time is omitted; --time and --json override it.
    let utc_time = UiPreferences {
        time: Some(TimePref::Utc),
        ..UiPreferences::default()
    };
    assert_eq!(
        Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &utc_time,
            true,
        )
        .time,
        TimeFormat::Utc
    );
    assert_eq!(
        Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            Some(TimeChoice::Relative),
            false,
            Verbosity::Normal,
            &utc_time,
            true,
        )
        .time,
        TimeFormat::Relative
    );
    let rel_time = UiPreferences {
        time: Some(TimePref::Relative),
        ..UiPreferences::default()
    };
    assert_eq!(
        Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &rel_time,
            false,
        )
        .time,
        TimeFormat::Relative
    );
    assert_eq!(
        Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            true,
            Verbosity::Normal,
            &rel_time,
            true,
        ),
        Presentation::json()
    );

    // validate_pager_command accepts auto, never, and valid commands; rejects blank and unterminated quotes.
    assert!(validate_pager_command("auto").is_ok());
    assert!(validate_pager_command("never").is_ok());
    assert!(validate_pager_command("less -FRX").is_ok());
    assert!(validate_pager_command("   ").is_err());
    assert!(validate_pager_command("less 'unterminated").is_err());
    assert!(validate_pager_command("\"\"").is_err());
}
