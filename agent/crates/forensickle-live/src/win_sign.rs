//! Authenticode: is this file signed, by whom, and does Windows trust it.
//!
//! A file can carry its signature inside itself, or be vouched for by a
//! catalog file elsewhere on the system. Most of Windows' own executables are
//! catalog-signed, so both are checked: the embedded signature first, then
//! the catalogs.
//!
//! Verification never goes to the network. Revocation is not checked and
//! certificates are only looked up in what the machine already has cached,
//! so that verifying files on an isolated or compromised host neither stalls
//! nor announces itself.

use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, CERT_E_CHAINING, CERT_E_EXPIRED, CERT_E_REVOKED, CERT_E_UNTRUSTEDROOT, FILETIME,
    GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE, TRUST_E_BAD_DIGEST, TRUST_E_EXPLICIT_DISTRUST,
    TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN,
    TRUST_E_SUBJECT_NOT_TRUSTED,
};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{
    CertNameToStrW, CryptDecodeObject, BCRYPT_SHA256_ALGORITHM, CERT_X500_NAME_STR,
    CRYPT_ATTRIBUTES, CRYPT_INTEGER_BLOB, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust, SPC_LINK,
    SPC_SP_OPUS_INFO, SPC_SP_OPUS_INFO_OBJID, SPC_URL_LINK_CHOICE,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};

/// 100-nanosecond intervals between 1601-01-01 and 1970-01-01.
const UNIX_EPOCH_AS_FILETIME: u64 = 116_444_736_000_000_000;
const SPC_FILE_LINK_CHOICE: u32 = 3;
const OPUS_INFO_OID: &[u8] = b"1.3.6.1.4.1.311.2.1.12";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Signature {
    /// True when Windows trusts the signature.
    pub trusted: bool,
    /// Why not, when it does not: `no_signature`, `bad_digest`, ...
    pub error: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    /// Certificate serial number, lower-case hex.
    pub serial: Option<String>,
    pub program_name: Option<String>,
    pub publisher_link: Option<String>,
    pub more_info_link: Option<String>,
    /// When the signature was countersigned, UTC epoch milliseconds.
    pub timestamp: Option<i64>,
    /// The catalog file that vouches for the file, if that is how it is signed.
    pub catalog: Option<String>,
}

/// Holds the catalog databases open across many files.
pub struct Verifier {
    /// Catalog contexts, newest hash algorithm first. Catalogs are indexed by
    /// the hash they were built with, and older ones use SHA-1.
    catalogs: Vec<isize>,
}

impl Default for Verifier {
    fn default() -> Self {
        Verifier::new()
    }
}

impl Verifier {
    pub fn new() -> Verifier {
        let mut catalogs = Vec::new();
        // SAFETY: each context is written only on success and released in Drop.
        unsafe {
            for algorithm in [BCRYPT_SHA256_ALGORITHM, null()] {
                let mut context = 0isize;
                if CryptCATAdminAcquireContext2(&mut context, null(), algorithm, null(), 0) != 0
                    && context != 0
                {
                    catalogs.push(context);
                }
            }
        }
        Verifier { catalogs }
    }

    pub fn verify(&self, path: &str) -> Signature {
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` is NUL-terminated and outlives every call that uses it.
        unsafe {
            let (result, embedded) = verify_embedded(&wide);
            if !is_unsigned(result) {
                return finish(result, embedded, None);
            }
            match self.verify_by_catalog(&wide) {
                Some((result, signature, catalog)) => finish(result, signature, Some(catalog)),
                None => finish(result, embedded, None),
            }
        }
    }

    /// SAFETY: `wide` must be a NUL-terminated path.
    unsafe fn verify_by_catalog(&self, wide: &[u16]) -> Option<(i32, Signature, String)> {
        let file = CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        );
        if file == INVALID_HANDLE_VALUE {
            return None;
        }
        let file = Owned(file);

        for &admin in &self.catalogs {
            let mut hash = [0u8; 64];
            let mut hash_length = hash.len() as u32;
            if CryptCATAdminCalcHashFromFileHandle2(
                admin,
                file.0,
                &mut hash_length,
                hash.as_mut_ptr(),
                0,
            ) == 0
            {
                continue;
            }
            let hash_length = (hash_length as usize).min(hash.len());
            let catalog = CryptCATAdminEnumCatalogFromHash(
                admin,
                hash.as_ptr(),
                hash_length as u32,
                0,
                null_mut(),
            );
            if catalog == 0 {
                continue;
            }
            let mut info: CATALOG_INFO = zeroed();
            info.cbStruct = size_of::<CATALOG_INFO>() as u32;
            let found = CryptCATCatalogInfoFromContext(catalog, &mut info, 0) != 0;
            let outcome = found.then(|| {
                // A catalog lists its members by the hex of their hash.
                let tag: Vec<u16> = hex_upper(&hash[..hash_length])
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                let mut member: WINTRUST_CATALOG_INFO = zeroed();
                member.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
                member.pcwszCatalogFilePath = info.wszCatalogFile.as_ptr();
                member.pcwszMemberTag = tag.as_ptr();
                member.pcwszMemberFilePath = wide.as_ptr();
                member.hMemberFile = file.0;
                member.pbCalculatedFileHash = hash.as_mut_ptr();
                member.cbCalculatedFileHash = hash_length as u32;
                member.hCatAdmin = admin;

                let mut data = trust_data();
                data.dwUnionChoice = WTD_CHOICE_CATALOG;
                data.Anonymous.pCatalog = &mut member;
                let (result, signature) = run(&mut data);
                (result, signature, wide_to_string(&info.wszCatalogFile))
            });
            CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
            if outcome.is_some() {
                return outcome;
            }
        }
        None
    }
}

impl Drop for Verifier {
    fn drop(&mut self) {
        for &context in &self.catalogs {
            // SAFETY: each context was acquired in `new` and is released once.
            unsafe {
                CryptCATAdminReleaseContext(context, 0);
            }
        }
    }
}

/// Closes the handle when dropped.
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle was returned open by the API and is closed once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// The settings every check shares: no prompts, no revocation, no network.
fn trust_data() -> WINTRUST_DATA {
    // SAFETY: WINTRUST_DATA is plain data for which all-zero is valid.
    let mut data: WINTRUST_DATA = unsafe { zeroed() };
    data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    data
}

/// SAFETY: `wide` must be a NUL-terminated path.
unsafe fn verify_embedded(wide: &[u16]) -> (i32, Signature) {
    let mut file: WINTRUST_FILE_INFO = zeroed();
    file.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
    file.pcwszFilePath = wide.as_ptr();
    let mut data = trust_data();
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous.pFile = &mut file;
    run(&mut data)
}

/// Verifies, reads the signer out of the result, and releases the result.
///
/// SAFETY: `data` must be fully set up, with its union pointing at a
/// structure that stays alive for the duration of the call.
unsafe fn run(data: &mut WINTRUST_DATA) -> (i32, Signature) {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let pointer = (data as *mut WINTRUST_DATA).cast();
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    let result = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, pointer);
    let signature = signer_details(data.hWVTStateData);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, pointer);
    (result, signature)
}

/// Who signed, from the state a verification leaves behind.
///
/// SAFETY: `state` must be the state handle of a verification that has not
/// been closed yet, or null.
unsafe fn signer_details(state: HANDLE) -> Signature {
    let mut out = Signature::default();
    if state.is_null() {
        return out;
    }
    let provider = WTHelperProvDataFromStateData(state);
    if provider.is_null() {
        return out;
    }
    let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
    if signer.is_null() {
        return out;
    }
    let signer = &*signer;

    if signer.csCertChain > 0 && !signer.pasCertChain.is_null() {
        let certificate = (*signer.pasCertChain).pCert;
        if !certificate.is_null() && !(*certificate).pCertInfo.is_null() {
            let info = &*(*certificate).pCertInfo;
            out.subject = name_string(&info.Subject);
            out.issuer = name_string(&info.Issuer);
            out.serial = serial_hex(&info.SerialNumber);
        }
    }
    if !signer.psSigner.is_null() {
        read_opus_info(&(*signer.psSigner).AuthAttrs, &mut out);
    }
    if signer.csCounterSigners > 0 && !signer.pasCounterSigners.is_null() {
        out.timestamp = filetime_ms(&(*signer.pasCounterSigners).sftVerifyAsOf);
    }
    out
}

/// A certificate name in the order it is encoded: `C=US, ..., CN=Name`.
///
/// SAFETY: `name` must be a valid encoded name blob.
unsafe fn name_string(name: &CRYPT_INTEGER_BLOB) -> Option<String> {
    let needed = CertNameToStrW(X509_ASN_ENCODING, name, CERT_X500_NAME_STR, null_mut(), 0);
    if needed <= 1 {
        return None;
    }
    let mut buffer = vec![0u16; needed as usize];
    CertNameToStrW(
        X509_ASN_ENCODING,
        name,
        CERT_X500_NAME_STR,
        buffer.as_mut_ptr(),
        needed,
    );
    let text = wide_to_string(&buffer);
    (!text.is_empty()).then_some(text)
}

/// SAFETY: `serial` must describe `cbData` readable bytes, or be empty.
unsafe fn serial_hex(serial: &CRYPT_INTEGER_BLOB) -> Option<String> {
    if serial.pbData.is_null() || serial.cbData == 0 {
        return None;
    }
    let bytes = std::slice::from_raw_parts(serial.pbData, serial.cbData as usize);
    Some(serial_from_little_endian(bytes))
}

/// The publisher's description of the program, an optional signed attribute.
///
/// SAFETY: `attributes` must be a valid attribute list.
unsafe fn read_opus_info(attributes: &CRYPT_ATTRIBUTES, out: &mut Signature) {
    if attributes.rgAttr.is_null() {
        return;
    }
    for index in 0..attributes.cAttr as usize {
        let attribute = &*attributes.rgAttr.add(index);
        if !c_string_is(attribute.pszObjId, OPUS_INFO_OID)
            || attribute.cValue == 0
            || attribute.rgValue.is_null()
        {
            continue;
        }
        let value = &*attribute.rgValue;
        let encoding = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        let mut needed = 0u32;
        CryptDecodeObject(
            encoding,
            SPC_SP_OPUS_INFO_OBJID,
            value.pbData,
            value.cbData,
            0,
            null_mut(),
            &mut needed,
        );
        if needed == 0 {
            return;
        }
        // u64s, so the pointers inside the decoded structure are aligned.
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        let mut size = (buffer.len() * 8) as u32;
        if CryptDecodeObject(
            encoding,
            SPC_SP_OPUS_INFO_OBJID,
            value.pbData,
            value.cbData,
            0,
            buffer.as_mut_ptr().cast(),
            &mut size,
        ) == 0
        {
            return;
        }
        let opus = &*(buffer.as_ptr() as *const SPC_SP_OPUS_INFO);
        out.program_name = wide_pointer_to_string(opus.pwszProgramName);
        out.more_info_link = link_string(opus.pMoreInfo);
        out.publisher_link = link_string(opus.pPublisherInfo);
        return;
    }
}

/// SAFETY: `link` must be null or point to a valid SPC_LINK.
unsafe fn link_string(link: *const SPC_LINK) -> Option<String> {
    if link.is_null() {
        return None;
    }
    let link = &*link;
    match link.dwLinkChoice {
        SPC_URL_LINK_CHOICE => wide_pointer_to_string(link.Anonymous.pwszUrl),
        SPC_FILE_LINK_CHOICE => wide_pointer_to_string(link.Anonymous.pwszFile),
        _ => None,
    }
}

/// SAFETY: `text` must be null or point to a NUL-terminated UTF-16 string.
unsafe fn wide_pointer_to_string(text: *const u16) -> Option<String> {
    if text.is_null() {
        return None;
    }
    let mut length = 0usize;
    while *text.add(length) != 0 {
        length += 1;
    }
    let out = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
    (!out.is_empty()).then_some(out)
}

/// SAFETY: `text` must be null or point to a NUL-terminated byte string.
unsafe fn c_string_is(text: *const u8, expected: &[u8]) -> bool {
    if text.is_null() {
        return false;
    }
    for (index, &byte) in expected.iter().enumerate() {
        if *text.add(index) != byte {
            return false;
        }
    }
    *text.add(expected.len()) == 0
}

fn filetime_ms(time: &FILETIME) -> Option<i64> {
    let ticks = (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    (ticks > UNIX_EPOCH_AS_FILETIME).then(|| ((ticks - UNIX_EPOCH_AS_FILETIME) / 10_000) as i64)
}

fn wide_to_string(buffer: &[u16]) -> String {
    let end = buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Windows stores a serial number least significant byte first; it is
/// written most significant first.
fn serial_from_little_endian(bytes: &[u8]) -> String {
    bytes.iter().rev().map(|b| format!("{b:02x}")).collect()
}

/// These results mean the file itself carries no signature Windows can read,
/// so a catalog may still vouch for it.
fn is_unsigned(result: i32) -> bool {
    matches!(
        result,
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN
    )
}

fn finish(result: i32, mut signature: Signature, catalog: Option<String>) -> Signature {
    signature.trusted = result == 0;
    signature.error = error_name(result);
    signature.catalog = catalog;
    signature
}

pub fn error_name(result: i32) -> Option<String> {
    let name = match result {
        0 => return None,
        TRUST_E_NOSIGNATURE => "no_signature",
        TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => "not_a_signable_file",
        TRUST_E_BAD_DIGEST => "bad_digest",
        TRUST_E_SUBJECT_NOT_TRUSTED => "not_trusted",
        TRUST_E_EXPLICIT_DISTRUST => "explicitly_distrusted",
        CERT_E_UNTRUSTEDROOT => "untrusted_root",
        CERT_E_CHAINING => "chain_incomplete",
        CERT_E_EXPIRED => "expired",
        CERT_E_REVOKED => "revoked",
        other => return Some(format!("0x{:08X}", other as u32)),
    };
    Some(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_numbers_are_written_most_significant_byte_first() {
        assert_eq!(
            serial_from_little_endian(&[0x16, 0x00, 0x00, 0x33]),
            "33000016"
        );
        assert_eq!(serial_from_little_endian(&[]), "");
        assert_eq!(hex_upper(&[0xab, 0x01]), "AB01");
    }

    #[test]
    fn results_are_named() {
        assert_eq!(error_name(0), None);
        assert_eq!(
            error_name(TRUST_E_NOSIGNATURE).as_deref(),
            Some("no_signature")
        );
        assert_eq!(
            error_name(TRUST_E_BAD_DIGEST).as_deref(),
            Some("bad_digest")
        );
        assert_eq!(
            error_name(0x8009_2026_u32 as i32).as_deref(),
            Some("0x80092026")
        );
        assert!(is_unsigned(TRUST_E_NOSIGNATURE) && !is_unsigned(TRUST_E_BAD_DIGEST));
    }

    #[test]
    fn object_identifiers_are_compared_whole() {
        let exact = b"1.3.6.1.4.1.311.2.1.12\0";
        let longer = b"1.3.6.1.4.1.311.2.1.120\0";
        // SAFETY: both are NUL-terminated.
        unsafe {
            assert!(c_string_is(exact.as_ptr(), OPUS_INFO_OID));
            assert!(!c_string_is(longer.as_ptr(), OPUS_INFO_OID));
            assert!(!c_string_is(null(), OPUS_INFO_OID));
        }
    }

    /// Windows' own files are catalog-signed; a file we just wrote is not signed.
    #[cfg(windows)]
    #[test]
    fn system_files_are_trusted_and_fresh_files_are_unsigned() {
        let verifier = Verifier::new();
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let kernel = verifier.verify(&format!("{root}\\System32\\ntoskrnl.exe"));
        assert!(kernel.trusted, "ntoskrnl.exe: {kernel:?}");
        assert!(
            kernel
                .subject
                .as_deref()
                .is_some_and(|s| s.contains("Microsoft")),
            "{kernel:?}"
        );
        assert!(
            kernel.issuer.is_some() && kernel.serial.is_some(),
            "{kernel:?}"
        );

        let path =
            std::env::temp_dir().join(format!("forensickle-unsigned-{}.exe", std::process::id()));
        std::fs::write(&path, b"MZ not really a program").unwrap();
        let unsigned = verifier.verify(&path.display().to_string());
        std::fs::remove_file(&path).unwrap();
        assert!(!unsigned.trusted);
        assert!(
            unsigned.error.is_some() && unsigned.subject.is_none(),
            "{unsigned:?}"
        );

        let missing = verifier.verify("C:\\definitely\\not\\here.exe");
        assert!(!missing.trusted && missing.error.is_some());
    }
}
