//! Internal zero-derive `clap` builder and `ArgMatches` extraction helpers for
//! `pqvcs-sign`.
//!
//! Kept internal to `pqvcs-sign` so the signing tool remains decoupled from
//! `pqvcs-cli-runtime` and its transitive dependency graph.

#![allow(dead_code)]

use std::error::Error as StdError;
use std::ops::RangeBounds;
use std::str::FromStr;

use clap::builder::{
    EnumValueParser, RangedI64ValueParser, RangedU64ValueParser, ValueParser, ValueRange,
};
use clap::error::ErrorKind;
use clap::{Arg, ArgAction, ArgMatches, ValueEnum};

pub(crate) fn flag(id: &'static str) -> Arg {
    Arg::new(id).action(ArgAction::SetTrue)
}

pub(crate) fn count(id: &'static str) -> Arg {
    Arg::new(id).action(ArgAction::Count)
}

pub(crate) fn string(id: &'static str) -> Arg {
    Arg::new(id).value_parser(ValueParser::string())
}

pub(crate) fn strings(id: &'static str) -> Arg {
    Arg::new(id)
        .action(ArgAction::Append)
        .value_parser(ValueParser::string())
}

pub(crate) fn path(id: &'static str) -> Arg {
    Arg::new(id).value_parser(ValueParser::path_buf())
}

pub(crate) fn paths(id: &'static str) -> Arg {
    Arg::new(id)
        .action(ArgAction::Append)
        .value_parser(ValueParser::path_buf())
}

pub(crate) fn os_string(id: &'static str) -> Arg {
    Arg::new(id).value_parser(ValueParser::os_string())
}

pub(crate) fn os_strings(id: &'static str) -> Arg {
    Arg::new(id)
        .action(ArgAction::Append)
        .value_parser(ValueParser::os_string())
}

pub(crate) fn value_enum<T>(id: &'static str) -> Arg
where
    T: ValueEnum + Clone + Send + Sync + 'static,
{
    Arg::new(id).value_parser(EnumValueParser::<T>::new())
}

pub(crate) fn value_enums<T>(id: &'static str) -> Arg
where
    T: ValueEnum + Clone + Send + Sync + 'static,
{
    Arg::new(id)
        .action(ArgAction::Append)
        .value_parser(EnumValueParser::<T>::new())
}

pub(crate) fn ranged_i64<T>(id: &'static str) -> Arg
where
    T: TryFrom<i64> + Clone + Send + Sync + 'static,
    <T as TryFrom<i64>>::Error: StdError + Send + Sync + 'static,
{
    Arg::new(id).value_parser(RangedI64ValueParser::<T>::new())
}

pub(crate) fn ranged_i64_in<T, B>(id: &'static str, range: B) -> Arg
where
    T: TryFrom<i64> + Clone + Send + Sync + 'static,
    <T as TryFrom<i64>>::Error: StdError + Send + Sync + 'static,
    B: RangeBounds<i64>,
    ValueRange: From<B>,
{
    Arg::new(id).value_parser(RangedI64ValueParser::<T>::new().range(range))
}

pub(crate) fn ranged_u64<T>(id: &'static str) -> Arg
where
    T: TryFrom<u64> + Clone + Send + Sync + 'static,
    <T as TryFrom<u64>>::Error: StdError + Send + Sync + 'static,
{
    Arg::new(id).value_parser(RangedU64ValueParser::<T>::new())
}

pub(crate) fn ranged_u64_in<T, B>(id: &'static str, range: B) -> Arg
where
    T: TryFrom<u64> + Clone + Send + Sync + 'static,
    <T as TryFrom<u64>>::Error: StdError + Send + Sync + 'static,
    B: RangeBounds<u64>,
    ValueRange: From<B>,
{
    Arg::new(id).value_parser(RangedU64ValueParser::<T>::new().range(range))
}

pub(crate) fn parsed<T>(id: &'static str) -> Arg
where
    T: FromStr + Clone + Send + Sync + 'static,
    <T as FromStr>::Err: Into<Box<dyn StdError + Send + Sync>>,
{
    Arg::new(id).value_parser(ValueParser::new(|raw: &str| {
        raw.parse::<T>().map_err(Into::into)
    }))
}

pub(crate) fn u8_arg(id: &'static str) -> Arg {
    ranged_u64::<u8>(id)
}

pub(crate) fn u16_arg(id: &'static str) -> Arg {
    ranged_u64::<u16>(id)
}

pub(crate) fn u32_arg(id: &'static str) -> Arg {
    ranged_u64::<u32>(id)
}

pub(crate) fn u64_arg(id: &'static str) -> Arg {
    ranged_u64::<u64>(id)
}

pub(crate) fn usize_arg(id: &'static str) -> Arg {
    ranged_u64::<usize>(id)
}

pub(crate) fn i64_arg(id: &'static str) -> Arg {
    ranged_i64::<i64>(id)
}

pub(crate) fn take_flag(matches: &mut ArgMatches, id: &str) -> bool {
    matches.get_flag(id)
}

pub(crate) fn take_count(matches: &mut ArgMatches, id: &str) -> u8 {
    matches.get_count(id)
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
