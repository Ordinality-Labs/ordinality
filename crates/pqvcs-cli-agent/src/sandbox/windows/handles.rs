//! RAII Win32 kernel handle and `PROC_THREAD_ATTRIBUTE_LIST` wrappers for the
//! Windows AppContainer + Job Object sandbox driver.

#![allow(unsafe_code)]

use std::io;
use std::mem::size_of;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::SECURITY_CAPABILITIES;
use windows_sys::Win32::System::Threading::{
    DeleteProcThreadAttributeList, InitializeProcThreadAttributeList, UpdateProcThreadAttribute,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
};

/// Owned Win32 kernel handle, released via `CloseHandle` on drop.
#[derive(Debug)]
pub(super) struct OwnedHandle(HANDLE);

impl OwnedHandle {
    pub(super) fn from_raw(handle: HANDLE, api_name: &str) -> io::Result<Self> {
        if handle.is_null() {
            return Err(io::Error::other(format!(
                "{api_name} succeeded but returned a null handle"
            )));
        }
        Ok(Self(handle))
    }

    pub(super) fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid non-null handle exclusively owned by `self`.
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

/// RAII wrapper around an initialized `PROC_THREAD_ATTRIBUTE_LIST`.
pub(super) struct ProcThreadAttributeList {
    _buf: Vec<u64>,
    ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl ProcThreadAttributeList {
    pub(super) fn new(attribute_count: u32) -> io::Result<Self> {
        let mut size: usize = 0;
        // SAFETY: First call queries required buffer size with null list pointer.
        unsafe {
            let _ =
                InitializeProcThreadAttributeList(ptr::null_mut(), attribute_count, 0, &mut size);
        }
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let word_count = size.div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; word_count];
        let list_ptr: LPPROC_THREAD_ATTRIBUTE_LIST = buf.as_mut_ptr().cast();
        // SAFETY: `buf` is 8-byte aligned and holds at least `size` bytes.
        if unsafe { InitializeProcThreadAttributeList(list_ptr, attribute_count, 0, &mut size) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            _buf: buf,
            ptr: list_ptr,
        })
    }

    pub(super) fn as_ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.ptr
    }

    /// Attaches `security_caps` to this attribute list.
    ///
    /// # Safety
    /// `security_caps` and all SIDs it references must remain alive and at
    /// stable addresses until after this `ProcThreadAttributeList` is dropped.
    pub(super) unsafe fn set_security_capabilities(
        &mut self,
        security_caps: &mut SECURITY_CAPABILITIES,
    ) -> io::Result<()> {
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.ptr,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (&raw mut *security_caps).cast(),
                size_of::<SECURITY_CAPABILITIES>(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for ProcThreadAttributeList {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was initialized by `InitializeProcThreadAttributeList`.
            unsafe {
                DeleteProcThreadAttributeList(self.ptr);
            }
            self.ptr = ptr::null_mut();
        }
    }
}
