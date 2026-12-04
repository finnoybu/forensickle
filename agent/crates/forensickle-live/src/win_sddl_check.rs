//! Checks the security descriptors read from NTFS's own store against
//! Windows' own reading of the same bytes. Tests only.
//!
//! For each descriptor in `$Secure:$SDS` of the system drive, Windows puts
//! the stored bytes into SDDL; the parser's SDDL is read back by Windows
//! and put into SDDL the same way. The two must be the same: the parser
//! said what the descriptor says. (They are compared after Windows has
//! read the parser's text because SDDL can say the same thing more than
//! one way: an account by its alias or its full SID, say.)

use std::io::Read;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};

/// Owner, group, DACL, SACL, integrity label, resource attributes, central
/// access policy and process trust label.
const EVERYTHING: u32 = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80;

/// Windows' SDDL for the self-relative descriptor `bytes`.
fn windows_sddl(bytes: &[u8]) -> Option<String> {
    let mut text: *mut u16 = null_mut();
    let mut length = 0u32;
    // SAFETY: `bytes` is a self-relative descriptor that outlives the
    // call; the string Windows returns is read and freed once.
    unsafe {
        if ConvertSecurityDescriptorToStringSecurityDescriptorW(
            bytes.as_ptr() as *mut _,
            SDDL_REVISION_1,
            EVERYTHING,
            &mut text,
            &mut length,
        ) == 0
        {
            return None;
        }
        let mut end = 0;
        while *text.add(end) != 0 {
            end += 1;
        }
        let out = String::from_utf16_lossy(std::slice::from_raw_parts(text, end));
        LocalFree(text.cast());
        Some(out)
    }
}

/// The descriptor Windows reads `sddl` as, put back into SDDL by Windows.
fn as_windows_reads_it(sddl: &str) -> Option<String> {
    let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut descriptor = null_mut();
    let mut size = 0u32;
    // SAFETY: `wide` is NUL-terminated; the descriptor Windows returns is
    // read and freed once.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            &mut size,
        ) == 0
        {
            return None;
        }
        let bytes = std::slice::from_raw_parts(descriptor as *const u8, size as usize).to_vec();
        LocalFree(descriptor);
        windows_sddl(&bytes)
    }
}

#[test]
fn every_descriptor_says_what_windows_reads_it_to_say() {
    if forensickle_core::privilege::is_elevated() != Some(true) {
        eprintln!("not elevated: a volume cannot be opened, skipping");
        return;
    }
    let drive = std::env::var("SystemDrive").unwrap();
    let path = format!(r"{drive}\$Secure:$SDS");
    let mut bytes = Vec::new();
    forensickle_core::rawread::open(std::path::Path::new(&path))
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    let parser = forensickle_parsers::lookup("ntfs_security", forensickle_core::Platform::Windows)
        .expect("a parser for ntfs_security");
    let source = forensickle_parsers::SourceFile::from_bytes(path.clone(), bytes.clone());
    let entries = parser.parse(&[source]).unwrap();
    assert!(entries.len() > 10, "{} descriptors", entries.len());

    let (mut same_text, mut unwritten, mut wrong) = (0, 0, Vec::new());
    for entry in &entries {
        let id = entry["security_id"].as_u64().unwrap();
        assert_eq!(entry["hash_matches"], true, "descriptor {id:#x}: hash");
        assert_eq!(entry["read_from_copy"], false, "descriptor {id:#x}");
        let offset = entry["offset"].as_u64().unwrap() as usize;
        let length = entry["length"].as_u64().unwrap() as usize;
        let raw = &bytes[offset + 20..offset + length];
        let expected =
            windows_sddl(raw).unwrap_or_else(|| panic!("Windows cannot read descriptor {id:#x}"));
        let Some(ours) = entry["sddl"].as_str() else {
            unwritten += 1;
            eprintln!(
                "{id:#x}: not put into SDDL ({}); Windows: {expected}",
                entry["note"]
            );
            continue;
        };
        if ours == expected {
            same_text += 1;
            continue;
        }
        match as_windows_reads_it(ours) {
            Some(read) if read == expected => {}
            read => wrong.push(format!(
                "{id:#x}\n  ours:    {ours}\n  read:    {}\n  Windows: {expected}",
                read.unwrap_or_else(|| "(Windows cannot read it)".into())
            )),
        }
    }
    eprintln!(
        "{} descriptors: {same_text} in the same words as Windows, {} saying the same in other \
         words, {unwritten} not put into SDDL, {} wrong",
        entries.len(),
        entries.len() - same_text - unwritten - wrong.len(),
        wrong.len()
    );
    assert!(
        wrong.is_empty(),
        "{} of {} descriptors differ from Windows' reading, the first:\n{}",
        wrong.len(),
        entries.len(),
        wrong
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert_eq!(unwritten, 0, "every descriptor is to be put into SDDL");
}
