//! Internal zero-derive `clap` builder and `ArgMatches` extraction helpers for
//! `pqvcs-sign-cli-schema`.

use std::error::Error as StdError;

use clap::builder::{EnumValueParser, RangedU64ValueParser, ValueParser};
use clap::error::ErrorKind;
use clap::{Arg, ArgAction, ArgMatches, ValueEnum};

pub(crate) fn flag(id: &'static str) -> Arg {
    Arg::new(id).action(ArgAction::SetTrue)
}

pub(crate) fn string(id: &'static str) -> Arg {
    Arg::new(id).value_parser(ValueParser::string())
}

pub(crate) fn path(id: &'static str) -> Arg {
    Arg::new(id).value_parser(ValueParser::path_buf())
}

pub(crate) fn paths(id: &'static str) -> Arg {
    Arg::new(id)
        .action(ArgAction::Append)
        .value_parser(ValueParser::path_buf())
}

pub(crate) fn value_enum<T>(id: &'static str) -> Arg
where
    T: ValueEnum + Clone + Send + Sync + 'static,
{
    Arg::new(id).value_parser(EnumValueParser::<T>::new())
}

pub(crate) fn ranged_u64<T>(id: &'static str) -> Arg
where
    T: TryFrom<u64> + Clone + Send + Sync + 'static,
    <T as TryFrom<u64>>::Error: StdError + Send + Sync + 'static,
{
    Arg::new(id).value_parser(RangedU64ValueParser::<T>::new())
}

pub(crate) fn u16_arg(id: &'static str) -> Arg {
    ranged_u64::<u16>(id)
}

pub(crate) fn u32_arg(id: &'static str) -> Arg {
    ranged_u64::<u32>(id)
}

pub(crate) fn take_flag(matches: &mut ArgMatches, id: &str) -> bool {
    matches.get_flag(id)
}

pub(crate) fn take_opt<T>(matches: &mut ArgMatches, id: &str) -> Result<Option<T>, clap::Error>
where
    T: Clone + Send + Sync + 'static,
{
    matches
        .try_remove_one::<T>(id)
        .map_err(|err| clap::Error::raw(ErrorKind::ValueValidation, err.to_string()))
}

pub(crate) fn take_req<T>(matches: &mut ArgMatches, id: &str) -> Result<T, clap::Error>
where
    T: Clone + Send + Sync + 'static,
{
    take_opt(matches, id)?.ok_or_else(|| {
        clap::Error::raw(
            ErrorKind::MissingRequiredArgument,
            format!("the following required argument was not provided: {id}"),
        )
    })
}

pub(crate) fn take_vec<T>(matches: &mut ArgMatches, id: &str) -> Result<Vec<T>, clap::Error>
where
    T: Clone + Send + Sync + 'static,
{
    Ok(matches
        .try_remove_many::<T>(id)
        .map_err(|err| clap::Error::raw(ErrorKind::ValueValidation, err.to_string()))?
        .map(Iterator::collect)
        .unwrap_or_default())
}

pub(crate) fn missing_subcommand() -> clap::Error {
    clap::Error::raw(
        ErrorKind::MissingSubcommand,
        "a subcommand is required but one was not provided",
    )
}

pub(crate) fn unknown_subcommand(name: &str) -> clap::Error {
    clap::Error::raw(
        ErrorKind::InvalidSubcommand,
        format!("unrecognized subcommand '{name}'"),
    )
}
