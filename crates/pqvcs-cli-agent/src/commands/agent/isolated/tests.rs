use std::ffi::OsString;

use super::super::{check_args, AgentArgs};
use crate::error::CliError;

#[test]
fn check_args_validates_isolated_workspace_and_base_flags() {
    let valid_isolated = AgentArgs {
        isolated: true,
        workspace: Some("agent-exp".to_owned()),
        base: Some("@-".to_owned()),
        ..AgentArgs::for_command(vec![OsString::from("true")])
    };
    assert!(check_args(&valid_isolated).is_ok());

    let workspace_without_isolated = AgentArgs {
        isolated: false,
        workspace: Some("agent-exp".to_owned()),
        ..AgentArgs::for_command(vec![OsString::from("true")])
    };
    assert!(matches!(
        check_args(&workspace_without_isolated),
        Err(CliError::BadAgentArgs(_))
    ));

    let base_without_isolated = AgentArgs {
        isolated: false,
        base: Some("@-".to_owned()),
        ..AgentArgs::for_command(vec![OsString::from("true")])
    };
    assert!(matches!(
        check_args(&base_without_isolated),
        Err(CliError::BadAgentArgs(_))
    ));

    let reserved_default = AgentArgs {
        isolated: true,
        workspace: Some("default".to_owned()),
        ..AgentArgs::for_command(vec![OsString::from("true")])
    };
    assert!(matches!(
        check_args(&reserved_default),
        Err(CliError::BadAgentArgs(_))
    ));

    let bad_workspace_name = AgentArgs {
        isolated: true,
        workspace: Some("../escape".to_owned()),
        ..AgentArgs::for_command(vec![OsString::from("true")])
    };
    assert!(check_args(&bad_workspace_name).is_err());
}
