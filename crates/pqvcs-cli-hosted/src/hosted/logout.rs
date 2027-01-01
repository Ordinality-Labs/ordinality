//! Local hosted credential logout and unenroll cleanup helpers.

use std::fs;

use pqvcs_cli_core::hosted_state::{clear_transport_credentials_path, HOSTED_CREDENTIALS_FILE};

use super::render::{
    emit_logout, status_text_with_credentials, status_unenrolled_text_with_credentials,
    write_status_unenrolled_with_credentials_json, write_status_with_credentials_json,
};
use super::{flush_dir, read_pin_optional, LogoutArgs, StatusArgs, TRANSPORT_PROFILE_FILE};
use crate::error::CliError;
use crate::json;
use crate::repo::Repo;
use crate::RunContext;

pub(super) fn status(repo: &Repo, _args: &StatusArgs, ctx: &RunContext) -> Result<(), CliError> {
    let creds = pqvcs_cli_core::hosted_state::inspect_hosted_credentials(
        repo.dir(),
        pqvcs_cli_core::hosted_state::current_time_ms(),
    );
    match read_pin_optional(repo)? {
        Some(pin) => {
            if ctx.is_json() {
                json::print_success_stream(ctx, "hosted status", |w| {
                    w.object(|obj| write_status_with_credentials_json(obj, &pin, &creds));
                })?;
            } else {
                ctx.print_human(&status_text_with_credentials(
                    &pin,
                    &creds,
                    ctx.presentation().style(),
                ))?;
            }
        }
        None => {
            if ctx.is_json() {
                json::print_success_stream(ctx, "hosted status", |w| {
                    w.object(|obj| write_status_unenrolled_with_credentials_json(obj, &creds));
                })?;
            } else {
                ctx.print_human(&status_unenrolled_text_with_credentials(
                    &creds,
                    ctx.presentation().style(),
                ))?;
            }
        }
    }
    Ok(())
}

pub(super) fn remove_local_credentials_and_transport(
    repo: &Repo,
) -> Result<(bool, bool), CliError> {
    let creds_path = repo.dir().join(HOSTED_CREDENTIALS_FILE);
    let removed_credentials = match fs::remove_file(&creds_path) {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(source) => return Err(CliError::io(creds_path.as_path(), source)),
    };
    let transport_path = repo.dir().join(TRANSPORT_PROFILE_FILE);
    let removed_transport = match fs::remove_file(&transport_path) {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(source) => return Err(CliError::io(transport_path.as_path(), source)),
    };
    Ok((removed_credentials, removed_transport))
}

pub(super) fn logout(repo: &Repo, _args: &LogoutArgs, ctx: &RunContext) -> Result<(), CliError> {
    let creds_path = repo.dir().join(HOSTED_CREDENTIALS_FILE);
    let removed_credentials = match fs::remove_file(&creds_path) {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(source) => return Err(CliError::io(creds_path.as_path(), source)),
    };
    let cleared_transport_credentials_path = clear_transport_credentials_path(repo.dir())
        .map_err(|source| CliError::io(repo.dir().join(TRANSPORT_PROFILE_FILE), source))?;
    flush_dir(repo.dir())?;
    emit_logout(ctx, removed_credentials, cleared_transport_credentials_path)
}
