use std::ffi::c_void;
use std::ptr::null_mut;
use std::slice;

use crate::error::{HackBrowserDataError, Result};

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

/// Decrypts a DPAPI-protected blob using the current user context.
pub fn decrypt_with_dpapi(ciphertext: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.is_empty() {
        return Ok(Vec::new());
    }

    unsafe {
        let mut input = DataBlob {
            cb_data: ciphertext.len() as u32,
            pb_data: ciphertext.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: null_mut(),
        };

        let status = CryptUnprotectData(
            &mut input,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        );

        if status == 0 {
            let err = std::io::Error::last_os_error();
            return Err(HackBrowserDataError::Message(format!(
                "CryptUnprotectData failed: {err}"
            )));
        }

        if output.pb_data.is_null() || output.cb_data == 0 {
            return Ok(Vec::new());
        }

        let decrypted = slice::from_raw_parts(output.pb_data, output.cb_data as usize).to_vec();
        LocalFree(output.pb_data.cast());
        Ok(decrypted)
    }
}

#[link(name = "Crypt32")]
unsafe extern "system" {
    fn CryptUnprotectData(
        data_in: *mut DataBlob,
        data_descr: *mut *mut u16,
        optional_entropy: *mut DataBlob,
        reserved: *mut c_void,
        prompt_struct: *mut c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "Kernel32")]
unsafe extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}
