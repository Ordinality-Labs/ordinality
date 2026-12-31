//! Lightweight, zero-derive `clap` builder and `ArgMatches` extraction helpers
//! shared by all `ord` CLI crates.
//!
//! All typed argument constructors bind explicit `clap::builder::ValueParser`
//! instances (`ValueParser::string()`, `ValueParser::path_buf()`,
//! `ValueParser::os_string()`, `RangedI64ValueParser`, `RangedU64ValueParser`,
//! and `EnumValueParser`) without invoking `clap_derive` or
//! `clap::value_parser!`.

use std::error::Error as StdError;
use std::ops::RangeBounds;
use std::str::FromStr;

use clap::builder::{
    EnumValueParser, RangedI64ValueParser, RangedU64ValueParser, ValueParser, ValueRange,
};
use clap::error::ErrorKind;
use clap::{Arg, ArgAction, ArgMatches, ValueEnum};

/// Constructs a boolean flag (`ArgAction::SetTrue`) with the given argument ID.
pub fn flag(id: &'static str) -> Arg {
    Arg::new(id).action(ArgAction::SetTrue)
}

/// Constructs a counted flag (`ArgAction::Count`) with the given argument ID.
pub fn count(id: &'static str) -> Arg {
    Arg::new(id).action(ArgAction::Count)
}

/// Constructs a single `String` argument using [`ValueParser::string()`].
pub fn string(id: &'static str) -> Arg {
    Arg::new(id).value_parser(ValueParser::string())
}

/// Constructs a repeatable `Vec<String>` argument (`ArgAction::Append`).
pub fn strings(id: &'static str) -> Arg {
    Arg::new(id)
        .action(ArgAction::Append)
        .value_parser(ValueParser::string())
}

/// Constructs a single `PathBuf` argument using [`ValueParser::path_buf()`].
pub fn path(id: &'static str) -> Arg {
    Arg::new(id).value_parser(ValueParser::path_buf())
}

/// Constructs a repeatable `Vec<PathBuf>` argument (`ArgAction::Append`).
pub fn paths(id: &'static str) -> Arg {
    Arg::new(id)
        .action(ArgAction::Append)
        .value_parser(ValueParser::path_buf())
}

/// Constructs a single `OsString` argument using [`ValueParser::os_string()`].
pub fn os_string(id: &'static str) -> Arg {
    Arg::new(id).value_parser(ValueParser::os_string())
}

/// Constructs a repeatable `Vec<OsString>` argument (`ArgAction::Append`).
pub fn os_strings(id: &'static str) -> Arg {
    Arg::new(id)
        .action(ArgAction::Append)
        .value_parser(ValueParser::os_string())
}

/// Constructs a single [`ValueEnum`] argument using [`EnumValueParser`].
pub fn value_enum<T>(id: &'static str) -> Arg
where
    T: ValueEnum + Clone + Send + Sync + 'static,
{
    Arg::new(id).value_parser(EnumValueParser::<T>::new())
}

/// Constructs a repeatable [`ValueEnum`] argument (`ArgAction::Append`).
pub fn value_enums<T>(id: &'static str) -> Arg
where
    T: ValueEnum + Clone + Send + Sync + 'static,
{
    Arg::new(id)
        .action(ArgAction::Append)
        .value_parser(EnumValueParser::<T>::new())
}

/// Constructs a signed or unsigned integer argument backed by [`RangedI64ValueParser`].
pub fn ranged_i64<T>(id: &'static str) -> Arg
where
    T: TryFrom<i64> + Clone + Send + Sync + 'static,
    <T as TryFrom<i64>>::Error: StdError + Send + Sync + 'static,
{
    Arg::new(id).value_parser(RangedI64ValueParser::<T>::new())
}

/// Constructs a bounded integer argument backed by [`RangedI64ValueParser::range`].
pub fn ranged_i64_in<T, B>(id: &'static str, range: B) -> Arg
where
    T: TryFrom<i64> + Clone + Send + Sync + 'static,
    <T as TryFrom<i64>>::Error: StdError + Send + Sync + 'static,
    B: RangeBounds<i64>,
    ValueRange: From<B>,
{
    Arg::new(id).value_parser(RangedI64ValueParser::<T>::new().range(range))
}

/// Constructs an unsigned integer argument backed by [`RangedU64ValueParser`].
pub fn ranged_u64<T>(id: &'static str) -> Arg
where
    T: TryFrom<u64> + Clone + Send + Sync + 'static,
    <T as TryFrom<u64>>::Error: StdError + Send + Sync + 'static,
{
    Arg::new(id).value_parser(RangedU64ValueParser::<T>::new())
}

/// Constructs a bounded unsigned integer argument backed by [`RangedU64ValueParser::range`].
pub fn ranged_u64_in<T, B>(id: &'static str, range: B) -> Arg
where
    T: TryFrom<u64> + Clone + Send + Sync + 'static,
    <T as TryFrom<u64>>::Error: StdError + Send + Sync + 'static,
    B: RangeBounds<u64>,
    ValueRange: From<B>,
{
    Arg::new(id).value_parser(RangedU64ValueParser::<T>::new().range(range))
}

/// Constructs an argument parsed via [`FromStr`] (e.g., `f64`, `u64`, `usize`).
pub fn parsed<T>(id: &'static str) -> Arg
where
    T: FromStr + Clone + Send + Sync + 'static,
    <T as FromStr>::Err: Into<Box<dyn StdError + Send + Sync>>,
{
    Arg::new(id).value_parser(ValueParser::new(|raw: &str| {
        raw.parse::<T>().map_err(Into::into)
    }))
}

/// Constructs a repeatable argument parsed via [`FromStr`] (`ArgAction::Append`).
pub fn parsed_many<T>(id: &'static str) -> Arg
where
    T: FromStr + Clone + Send + Sync + 'static,
    <T as FromStr>::Err: Into<Box<dyn StdError + Send + Sync>>,
{
    Arg::new(id)
        .action(ArgAction::Append)
        .value_parser(ValueParser::new(|raw: &str| {
            raw.parse::<T>().map_err(Into::into)
        }))
}

/// Constructs a single `u8` argument using [`RangedU64ValueParser`].
pub fn u8_arg(id: &'static str) -> Arg {
    ranged_u64::<u8>(id)
}

/// Constructs a single `u16` argument using [`RangedU64ValueParser`].
pub fn u16_arg(id: &'static str) -> Arg {
    ranged_u64::<u16>(id)
}

/// Constructs a single `u32` argument using [`RangedU64ValueParser`].
pub fn u32_arg(id: &'static str) -> Arg {
    ranged_u64::<u32>(id)
}

/// Constructs a single `u64` argument using [`RangedU64ValueParser`].
pub fn u64_arg(id: &'static str) -> Arg {
    ranged_u64::<u64>(id)
}

/// Constructs a single `usize` argument using [`RangedU64ValueParser`].
pub fn usize_arg(id: &'static str) -> Arg {
    ranged_u64::<usize>(id)
}

/// Constructs a single `i64` argument using [`RangedI64ValueParser`].
pub fn i64_arg(id: &'static str) -> Arg {
    ranged_i64::<i64>(id)
}

/// Constructs a single `f64` argument parsed via [`FromStr`].
pub fn f64_arg(id: &'static str) -> Arg {
    parsed::<f64>(id)
}

/// Extracts a boolean flag from `matches` (defaults to `false` when absent).
pub fn take_flag(matches: &mut ArgMatches, id: &str) -> bool {
    matches.get_flag(id)
}

/// Extracts a `u8` occurrence count from `matches` (defaults to `0` when absent).
pub fn take_count(matches: &mut ArgMatches, id: &str) -> u8 {
    matches.get_count(id)
}

/// Extracts an optional typed value from `matches`.
pub fn take_opt<T>(matches: &mut ArgMatches, id: &str) -> Result<Option<T>, clap::Error>
where
    T: Clone + Send + Sync + 'static,
{
    matches
        .try_remove_one::<T>(id)
        .map_err(|err| clap::Error::raw(ErrorKind::ValueValidation, err.to_string()))
}

/// Extracts a required typed value from `matches`.
pub fn take_req<T>(matches: &mut ArgMatches, id: &str) -> Result<T, clap::Error>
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

/// Extracts a `Vec<T>` of values from `matches` (empty when absent).
pub fn take_vec<T>(matches: &mut ArgMatches, id: &str) -> Result<Vec<T>, clap::Error>
where
    T: Clone + Send + Sync + 'static,
{
    Ok(matches
        .try_remove_many::<T>(id)
        .map_err(|err| clap::Error::raw(ErrorKind::ValueValidation, err.to_string()))?
        .map(Iterator::collect)
        .unwrap_or_default())
}

/// Returns a [`clap::Error`] indicating a required subcommand was missing.
pub fn missing_subcommand() -> clap::Error {
    clap::Error::raw(
        ErrorKind::MissingSubcommand,
        "a subcommand is required but one was not provided",
    )
}

/// Returns a [`clap::Error`] indicating an unrecognized subcommand name.
pub fn unknown_subcommand(name: &str) -> clap::Error {
    clap::Error::raw(
        ErrorKind::InvalidSubcommand,
        format!("unrecognized subcommand '{name}'"),
    )
}
