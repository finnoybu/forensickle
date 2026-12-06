//! The audit policy in effect, asked of Windows as `auditpol` asks.
//!
//! The categories and their subcategories are listed, each is named in
//! this machine's language, and the setting of each subcategory is read.
//! Reading the policy takes the security privilege, which an
//! administrator holds and must switch on; it is switched on in this
//! process's own token and nothing else is changed.

use std::ffi::c_void;
use std::ptr::null_mut;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LUID};
use windows_sys::Win32::Security::Authentication::Identity::{
    AuditEnumerateCategories, AuditEnumerateSubCategories, AuditFree, AuditLookupCategoryNameW,
    AuditLookupSubCategoryNameW, AuditQuerySystemPolicy, AUDIT_POLICY_INFORMATION,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::audit_policy::Subcategory;
use crate::win::wide_ptr_to_string;

fn guid_text(guid: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7]
    )
}

/// Switches on the privilege that reading the audit policy takes.
/// Failing only means the reading below is refused.
fn allow_security() {
    let name: Vec<u16> = "SeSecurityPrivilege\0".encode_utf16().collect();
    // SAFETY: every pointer is to a live local; the token is closed.
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) == 0 {
            return;
        }
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        if LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) != 0 {
            let wanted = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            AdjustTokenPrivileges(token, 0, &wanted, 0, null_mut(), null_mut());
        }
        CloseHandle(token);
    }
}

/// A name Windows allocated, read and freed.
///
/// SAFETY: `name` must be null or a string an Audit function returned.
unsafe fn take_name(name: *mut u16) -> Option<String> {
    let text = wide_ptr_to_string(name);
    if !name.is_null() {
        AuditFree(name as *const c_void);
    }
    text
}

/// Every subcategory of the audit policy with its setting.
pub fn policy() -> Result<Vec<Subcategory>, String> {
    allow_security();
    let mut found = Vec::new();
    // SAFETY: each array is read for exactly the count Windows returned
    // with it and freed once; each out-pointer is to a live local.
    unsafe {
        let mut categories: *mut GUID = null_mut();
        let mut count = 0u32;
        if !AuditEnumerateCategories(&mut categories, &mut count) {
            return Err(format!(
                "the audit categories could not be listed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let listed = std::slice::from_raw_parts(categories, count as usize).to_vec();
        AuditFree(categories as *const c_void);
        for category in &listed {
            let mut name: *mut u16 = null_mut();
            let category_name = if AuditLookupCategoryNameW(category, &mut name) {
                take_name(name)
            } else {
                None
            };
            let mut subcategories: *mut GUID = null_mut();
            let mut count = 0u32;
            if !AuditEnumerateSubCategories(category, false, &mut subcategories, &mut count) {
                return Err(format!(
                    "the subcategories of {} could not be listed: {}",
                    guid_text(category),
                    std::io::Error::last_os_error()
                ));
            }
            let under = std::slice::from_raw_parts(subcategories, count as usize).to_vec();
            AuditFree(subcategories as *const c_void);
            if under.is_empty() {
                continue;
            }
            let mut settings: *mut AUDIT_POLICY_INFORMATION = null_mut();
            if !AuditQuerySystemPolicy(under.as_ptr(), under.len() as u32, &mut settings) {
                return Err(format!(
                    "the audit policy could not be read: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let read = std::slice::from_raw_parts(settings, under.len());
            for setting in read {
                let mut name: *mut u16 = null_mut();
                let subcategory_name =
                    if AuditLookupSubCategoryNameW(&setting.AuditSubCategoryGuid, &mut name) {
                        take_name(name)
                    } else {
                        None
                    };
                found.push(Subcategory {
                    category: category_name.clone(),
                    category_guid: guid_text(category),
                    name: subcategory_name,
                    guid: guid_text(&setting.AuditSubCategoryGuid),
                    setting: setting.AuditingInformation,
                });
            }
            AuditFree(settings as *const c_void);
        }
    }
    Ok(found)
}
