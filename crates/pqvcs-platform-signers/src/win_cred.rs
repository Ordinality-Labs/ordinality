//! Native Windows Credential Manager (`CredReadW` / `CredFree`) lookup.
//!
//! Confines Win32 FFI `unsafe` code to `pqvcs-platform-signers` so
//! `pqvcs-keystore` retains `#![forbid(unsafe_code)]`.

use std::io;
use zeroize::Zeroizing;

/// Formats the Windows Credential Manager target name for `(service, account)`.
#[cfg_attr(not(windows), allow(dead_code))]
fn credential_target_name(service: &str, account: &str) -> String {
    format!("{service}/{account}")
}

/// Encodes a Rust string into a NUL-terminated UTF-16 buffer for Win32 `*W` APIs.
#[cfg_attr(not(windows), allow(dead_code))]
fn encode_utf16_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Decodes a Windows Credential Manager `CredentialBlob` into UTF-8 text.
///
/// Windows generic credentials may be stored either as UTF-8 bytes or as
/// UTF-16LE bytes (e.g. when created by PowerShell or Credential Manager UI).
#[cfg_attr(not(windows), allow(dead_code))]
fn decode_credential_blob(blob: &[u8]) -> Result<Zeroizing<String>, io::Error> {
    if let Ok(s) = std::str::from_utf8(blob) {
        let trimmed = s.trim_matches('\0').trim();
        if !trimmed.is_empty() && !trimmed.contains('\0') {
            return Ok(Zeroizing::new(trimmed.to_owned()));
        }
    }
    if blob.len().is_multiple_of(2) && !blob.is_empty() {
        let mut units = Vec::with_capacity(blob.len() / 2);
        for &[lo, hi] in blob.as_chunks::<2>().0 {
            units.push(u16::from_le_bytes([lo, hi]));
        }
        let decoded = Zeroizing::new(String::from_utf16(&units).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows credential blob is neither valid UTF-8 nor UTF-16LE",
            )
        })?);
        let trimmed = decoded.trim_matches('\0').trim();
        if !trimmed.is_empty() {
            return Ok(Zeroizing::new(trimmed.to_owned()));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "Windows credential blob is empty or invalid",
    ))
}

/// Reads a generic credential from Windows Credential Manager for
/// `keychain://<service>/<account>`.
#[cfg(windows)]
pub fn read_generic_credential(
    service: &str,
    account: &str,
) -> Result<Zeroizing<String>, io::Error> {
    use std::ptr;
    use windows_sys::Win32::Security::Credentials::{
        CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
    };

    let target = credential_target_name(service, account);
    let target_wide = encode_utf16_nul(&target);
    let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();

    // SAFETY: `target_wide` is NUL-terminated UTF-16 and `cred_ptr` is a valid
    // out-pointer. On success `CredReadW` allocates a `CREDENTIALW` buffer that
    // we immediately copy, zeroize, and release with `CredFree`.
    let ok = unsafe { CredReadW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
    if ok == 0 || cred_ptr.is_null() {
        return Err(io::Error::last_os_error());
    }

    let result = {
        // SAFETY: `cred_ptr` is non-null and initialized by `CredReadW`.
        let cred = unsafe { &*cred_ptr };
        let blob_len = usize::try_from(cred.CredentialBlobSize).unwrap_or(0);
        if cred.CredentialBlob.is_null() || blob_len == 0 {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows Credential Manager entry has an empty secret blob",
            ))
        } else {
            // SAFETY: `CredentialBlob` points to `blob_len` valid bytes owned by `cred_ptr`.
            let slice = unsafe { std::slice::from_raw_parts(cred.CredentialBlob, blob_len) };
            let copied = Zeroizing::new(slice.to_vec());
            decode_credential_blob(&copied)
        }
    };

    // SAFETY: `cred_ptr` was allocated by `CredReadW` and is freed exactly once.
    unsafe {
        CredFree(cred_ptr.cast());
    }
    result
}

/// Non-Windows stub (macOS and Linux use native OS keychain tools directly).
#[cfg(not(windows))]
pub fn read_generic_credential(
    _service: &str,
    _account: &str,
) -> Result<Zeroizing<String>, io::Error> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows Credential Manager is only available on Windows",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_name_and_utf16_encoding() {
        let name = credential_target_name("pqvcs-sign", "prod");
        assert_eq!(name, "pqvcs-sign/prod");
        let wide = encode_utf16_nul(&name);
        assert_eq!(*wide.last().unwrap(), 0);
        assert_eq!(String::from_utf16(&wide[..wide.len() - 1]).unwrap(), name);
    }

    #[test]
    fn decode_credential_blob_handles_utf8_and_utf16le() {
        let utf8 = decode_credential_blob(b"pqvcs-sk-v1:abc\n").unwrap();
        assert_eq!(utf8.as_str(), "pqvcs-sk-v1:abc");

        let utf16_bytes: Vec<u8> = "pqvcs-sk-v1:xyz"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let utf16 = decode_credential_blob(&utf16_bytes).unwrap();
        assert_eq!(utf16.as_str(), "pqvcs-sk-v1:xyz");

        assert!(decode_credential_blob(b"").is_err());
    }
}
