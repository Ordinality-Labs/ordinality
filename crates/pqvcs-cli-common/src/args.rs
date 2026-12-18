//! Shared `clap` value enums for profiles and hash algorithms.

use clap::ValueEnum;
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

/// A `--profile` value shared by `ord` and `pqvcs-sign`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProfileArg {
    /// Composite ML-DSA-87 + ECDSA P-384.
    Default,
    /// ML-DSA-87 only.
    Strict,
}

impl From<ProfileArg> for Profile {
    fn from(profile: ProfileArg) -> Self {
        match profile {
            ProfileArg::Default => Self::Default,
            ProfileArg::Strict => Self::Strict,
        }
    }
}

/// The profile's name as `--profile` spells it.
pub fn profile_name(profile: Profile) -> &'static str {
    match profile {
        Profile::Default => "default",
        Profile::Strict => "strict",
    }
}

/// A `--hash` value shared by `ord` and `pqvcs-sign`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HashArg {
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl From<HashArg> for HashAlgorithm {
    fn from(hash: HashArg) -> Self {
        match hash {
            HashArg::Sha384 => Self::Sha384,
            HashArg::Sha512 => Self::Sha512,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_arg_conversions_and_names() {
        assert_eq!(Profile::from(ProfileArg::Default), Profile::Default);
        assert_eq!(Profile::from(ProfileArg::Strict), Profile::Strict);
        assert_eq!(profile_name(Profile::Default), "default");
        assert_eq!(profile_name(Profile::Strict), "strict");
    }

    #[test]
    fn hash_arg_conversions() {
        assert_eq!(HashAlgorithm::from(HashArg::Sha384), HashAlgorithm::Sha384);
        assert_eq!(HashAlgorithm::from(HashArg::Sha512), HashAlgorithm::Sha512);
    }
}
