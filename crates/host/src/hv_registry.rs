//! Host-side registration for custom Hyper-V socket services.
//!
//! A host process that listens on an AF_HYPERV service GUID can accept
//! connections from guest partitions only after the GUID is registered under
//! `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices\<GUID>`.
//! Without that registry entry `bind` and loopback probing may appear to work,
//! while guest connects are refused with `WSAECONNREFUSED` (os error 10061).

#[cfg(not(windows))]
use anyhow::Result;
#[cfg(not(windows))]
use hvproxy_proto::guid::HvGuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationOutcome {
    /// The service GUID was already present in the registry.
    AlreadyRegistered,
    /// The current elevated process created the registry entry.
    Registered,
    /// A helper copy of this executable was elevated (UAC) and created the entry.
    RegisteredElevated,
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::mem::size_of;
    use std::ptr;

    use anyhow::{bail, Context, Result};
    use hvproxy_proto::guid::HvGuid;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND,
        ERROR_SUCCESS, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_READ, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    use super::RegistrationOutcome;

    const ELEVATION_TIMEOUT_MS: u32 = 60_000;
    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SEE_MASK_FLAG_NO_UI: u32 = 0x0000_0400;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(super) fn service_subkey(guid: &HvGuid) -> String {
        format!(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices\{guid}"
        )
    }

    fn key_exists(subkey: &str) -> Result<bool> {
        let sub = wide(subkey);
        let mut hkey: HKEY = ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.as_ptr(), 0, KEY_READ, &mut hkey) };
        match rc {
            ERROR_SUCCESS => {
                unsafe { RegCloseKey(hkey) };
                Ok(true)
            }
            ERROR_FILE_NOT_FOUND => Ok(false),
            other => Err(io::Error::from_raw_os_error(other as i32).into()),
        }
    }

    fn register_direct(subkey: &str) -> Result<()> {
        let sub = wide(subkey);
        let mut hkey: HKEY = ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                sub.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                ptr::null(),
                &mut hkey,
                ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc as i32).into());
        }

        let name = wide("ElementName");
        let value = wide("hvproxy");
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                name.as_ptr(),
                0,
                REG_SZ,
                value.as_ptr() as *const u8,
                (value.len() * size_of::<u16>()) as u32,
            )
        };
        unsafe { RegCloseKey(hkey) };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc as i32).into());
        }
        Ok(())
    }

    fn spawn_elevated_helper(guid: &HvGuid) -> Result<()> {
        let exe = std::env::current_exe().context("failed to resolve current executable path")?;
        let exe_w = wide(&exe.to_string_lossy());
        let params_w = wide(&format!("--register-hv-service {guid}"));
        let verb_w = wide("runas");

        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
        info.lpVerb = verb_w.as_ptr();
        info.lpFile = exe_w.as_ptr();
        info.lpParameters = params_w.as_ptr();
        info.nShow = SW_HIDE;

        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_CANCELLED {
                bail!("administrator elevation was cancelled; Hyper-V service {guid} was not registered");
            }
            bail!("failed to request administrator elevation (Win32 error {code})");
        }

        if !info.hProcess.is_null() {
            let wait = unsafe { WaitForSingleObject(info.hProcess, ELEVATION_TIMEOUT_MS) };
            let mut exit_code = 1u32;
            if wait == WAIT_OBJECT_0 {
                unsafe { GetExitCodeProcess(info.hProcess, &mut exit_code) };
            }
            unsafe { CloseHandle(info.hProcess) };
            if wait == WAIT_TIMEOUT {
                bail!("timed out waiting for elevated registration helper");
            }
            if wait != WAIT_OBJECT_0 {
                bail!("failed to wait for elevated registration helper (status {wait})");
            }
            if exit_code != 0 {
                bail!("elevated registration helper failed (exit code {exit_code})");
            }
        }
        Ok(())
    }

    pub fn ensure_service_registered(service_guid: &HvGuid) -> Result<RegistrationOutcome> {
        let subkey = service_subkey(service_guid);
        if key_exists(&subkey)? {
            return Ok(RegistrationOutcome::AlreadyRegistered);
        }

        match register_direct(&subkey) {
            Ok(()) => Ok(RegistrationOutcome::Registered),
            Err(err)
                if err
                    .downcast_ref::<io::Error>()
                    .and_then(|e| e.raw_os_error())
                    == Some(ERROR_ACCESS_DENIED as i32) =>
            {
                spawn_elevated_helper(service_guid)?;
                if key_exists(&subkey)? {
                    Ok(RegistrationOutcome::RegisteredElevated)
                } else {
                    bail!("registry entry still missing after elevated registration: {subkey}")
                }
            }
            Err(err) => Err(err.context("failed to register Hyper-V service registry entry")),
        }
    }

    /// Handles the hidden `--register-hv-service <GUID>` invocation used by the
    /// elevated helper copy of `hvproxy-client`.
    pub fn run_helper_if_requested() -> Option<i32> {
        let args: Vec<String> = std::env::args().collect();
        let pos = args.iter().position(|a| a == "--register-hv-service")?;
        let Some(raw) = args.get(pos + 1) else {
            return Some(2);
        };
        let Ok(guid) = HvGuid::parse(raw) else {
            return Some(2);
        };
        Some(match register_direct(&service_subkey(&guid)) {
            Ok(()) => 0,
            Err(_) => 1,
        })
    }
}

#[cfg(windows)]
pub use imp::{ensure_service_registered, run_helper_if_requested};

#[cfg(not(windows))]
pub fn ensure_service_registered(_service_guid: &HvGuid) -> Result<RegistrationOutcome> {
    Ok(RegistrationOutcome::AlreadyRegistered)
}

#[cfg(not(windows))]
pub fn run_helper_if_requested() -> Option<i32> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_outcomes_are_distinct() {
        assert_ne!(
            RegistrationOutcome::AlreadyRegistered,
            RegistrationOutcome::Registered
        );
        assert_ne!(
            RegistrationOutcome::Registered,
            RegistrationOutcome::RegisteredElevated
        );
    }

    #[cfg(windows)]
    #[test]
    fn subkey_uses_canonical_guid() {
        let guid =
            hvproxy_proto::guid::HvGuid::parse("8F3A6B52-9C1E-4F2D-B7A4-6D2E8C9F1A30").unwrap();
        assert_eq!(
            imp::service_subkey(&guid),
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices\8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30"
        );
    }
}
