//! Isolated Windows CryptoAPI root certificate store loader.
//!
//! Opens the Windows `"ROOT"` system store via `CertOpenSystemStoreW` from
//! `crypt32.dll` and extracts X.509 DER-encoded root certificates for `rustls`.
//! Every handle is released via an RAII guard calling `CertCloseStore`.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr;
use std::slice;

use crate::error::CliError;

const X509_ASN_ENCODING: u32 = 0x0000_0001;
const ROOT_STORE_UTF16: [u16; 5] = [b'R' as u16, b'O' as u16, b'O' as u16, b'T' as u16, 0];

#[repr(C)]
struct CertContext {
    dw_cert_encoding_type: u32,
    pb_cert_encoded: *const u8,
    cb_cert_encoded: u32,
    p_cert_info: *const c_void,
    h_cert_store: *mut c_void,
}

#[link(name = "crypt32")]
unsafe extern "system" {
    fn CertOpenSystemStoreW(h_prov: usize, sz_subsystem_protocol: *const u16) -> *mut c_void;
    fn CertEnumCertificatesInStore(
        h_cert_store: *mut c_void,
        p_prev_cert_context: *const CertContext,
    ) -> *const CertContext;
    fn CertCloseStore(h_cert_store: *mut c_void, dw_flags: u32) -> i32;
}

struct CertStoreGuard(*mut c_void);

impl Drop for CertStoreGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was returned by `CertOpenSystemStoreW` and is closed once.
            unsafe {
                let _ = CertCloseStore(self.0, 0);
            }
        }
    }
}

/// Loads DER-encoded X.509 certificates from the Windows `ROOT` system certificate store.
pub(super) fn load_windows_root_certs() -> Result<Vec<Vec<u8>>, CliError> {
    // SAFETY: `ROOT_STORE_UTF16` is a valid NUL-terminated UTF-16 store name.
    let handle = unsafe { CertOpenSystemStoreW(0, ROOT_STORE_UTF16.as_ptr()) };
    if handle.is_null() {
        return Err(CliError::Forge(format!(
            "failed to open Windows ROOT certificate store: {}",
            std::io::Error::last_os_error()
        )));
    }
    let store = CertStoreGuard(handle);
    let mut certs = Vec::new();
    let mut prev: *const CertContext = ptr::null();
    loop {
        // SAFETY: `store.0` is an open `HCERTSTORE`; `prev` is either null or the
        // context returned by the immediately preceding call, which Windows frees.
        let ctx = unsafe { CertEnumCertificatesInStore(store.0, prev) };
        if ctx.is_null() {
            break;
        }
        prev = ctx;
        // SAFETY: `ctx` is non-null and valid until the next `CertEnumCertificatesInStore`
        // call or store close.
        let cert = unsafe { &*ctx };
        if (cert.dw_cert_encoding_type & X509_ASN_ENCODING) != 0
            && !cert.pb_cert_encoded.is_null()
            && cert.cb_cert_encoded > 0
        {
            let len = usize::try_from(cert.cb_cert_encoded).unwrap_or(0);
            if len > 0 {
                // SAFETY: `pb_cert_encoded` points to `cb_cert_encoded` readable bytes
                // owned by `ctx` for the duration of this iteration.
                let der = unsafe { slice::from_raw_parts(cert.pb_cert_encoded, len) };
                certs.push(der.to_vec());
            }
        }
    }
    Ok(certs)
}
