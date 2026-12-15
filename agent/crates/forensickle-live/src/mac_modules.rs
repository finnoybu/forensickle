//! The files each process on a Mac has mapped into its memory, asked
//! of the kernel. See `process_modules`.
//!
//! The kernel is asked for each part of a process's memory in turn,
//! from the lowest address up, and gives the file behind it where
//! there is one. A file is mapped in several parts, its code apart from
//! its data, and they are put together here: one module for each file,
//! at the lowest address it is found at, with the bytes of all its
//! parts.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use crate::process_modules::Module;

/// A part of a process's memory that has a file behind it.
pub(crate) struct Region {
    pub address: u64,
    pub size: u64,
    pub path: String,
}

/// One module for each file, in the order the files are first met.
pub(crate) fn together(regions: Vec<Region>) -> Vec<Module> {
    let mut modules: Vec<Module> = Vec::new();
    for region in regions {
        match modules.iter_mut().find(|module| module.path == region.path) {
            Some(module) => module.size += region.size,
            None => modules.push(Module {
                name: region
                    .path
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
                    .to_string(),
                path: region.path,
                base: region.address,
                size: region.size,
            }),
        }
    }
    modules
}

/// A process with its name and its modules, or why they were not given.
pub(crate) type Listed = (u32, String, Result<Vec<Module>, String>);

#[cfg(target_os = "macos")]
pub(crate) fn all() -> Result<Vec<Listed>, String> {
    use std::mem::size_of;

    /// `struct proc_regioninfo`.
    #[repr(C)]
    struct RegionInfo {
        protection: u32,
        max_protection: u32,
        inheritance: u32,
        flags: u32,
        offset: u64,
        behavior: u32,
        user_wired_count: u32,
        user_tag: u32,
        pages_resident: u32,
        pages_shared_now_private: u32,
        pages_swapped_out: u32,
        pages_dirtied: u32,
        ref_count: u32,
        shadow_depth: u32,
        share_mode: u32,
        private_pages_resident: u32,
        shared_pages_resident: u32,
        obj_id: u32,
        depth: u32,
        address: u64,
        size: u64,
    }

    /// `struct proc_regionwithpathinfo`.
    #[repr(C)]
    struct RegionWithPath {
        region: RegionInfo,
        vnode: libc::vnode_info_path,
    }

    const PROC_PIDREGIONPATHINFO: libc::c_int = 8;

    // SAFETY: with no buffer the call only says how many there are.
    let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if count <= 0 {
        return Err("the processes could not be listed".into());
    }
    let mut pids = vec![0 as libc::pid_t; count as usize + 64];
    let bytes = (pids.len() * size_of::<libc::pid_t>()) as libc::c_int;
    // SAFETY: the buffer is `bytes` long, and the call fills no more.
    let filled = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
    pids.truncate(filled.max(0) as usize);
    pids.sort_unstable();

    let mut listed = Vec::new();
    for pid in pids {
        // The kernel is no program with files mapped.
        if pid <= 0 {
            continue;
        }
        let mut name = [0u8; 256];
        // SAFETY: the buffer is as long as is said.
        let length = unsafe { libc::proc_name(pid, name.as_mut_ptr().cast(), name.len() as u32) };
        let name = String::from_utf8_lossy(&name[..length.max(0) as usize]).into_owned();

        let mut regions = Vec::new();
        let mut address = 0u64;
        let mut refused = None;
        loop {
            // SAFETY: the structure is plain numbers and bytes, for
            // which nought is a value.
            let mut info: RegionWithPath = unsafe { std::mem::zeroed() };
            // SAFETY: the buffer is the structure and its size is given.
            let got = unsafe {
                libc::proc_pidinfo(
                    pid,
                    PROC_PIDREGIONPATHINFO,
                    address,
                    (&mut info as *mut RegionWithPath).cast(),
                    size_of::<RegionWithPath>() as libc::c_int,
                )
            };
            if got <= 0 {
                // Past the last part the kernel says there is no such
                // address; anything else at the first is a refusal.
                let why = std::io::Error::last_os_error();
                if address == 0 && why.raw_os_error() != Some(libc::EINVAL) {
                    refused = Some(why.to_string());
                }
                break;
            }
            let path: Vec<u8> = info
                .vnode
                .vip_path
                .iter()
                .flatten()
                .map(|byte| *byte as u8)
                .take_while(|byte| *byte != 0)
                .collect();
            if !path.is_empty() {
                regions.push(Region {
                    address: info.region.address,
                    size: info.region.size,
                    path: String::from_utf8_lossy(&path).into_owned(),
                });
            }
            let next = info.region.address.saturating_add(info.region.size);
            if next <= address {
                break;
            }
            address = next;
        }
        let modules = match refused {
            Some(why) => Err(why),
            None => Ok(together(regions)),
        };
        listed.push((pid as u32, name, modules));
    }
    Ok(listed)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn all() -> Result<Vec<Listed>, String> {
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_parts_of_a_file_are_one_module() {
        let part = |address, size, path: &str| Region {
            address,
            size,
            path: path.to_string(),
        };
        let modules = together(vec![
            part(0x1_0000_0000, 0x4000, "/usr/local/bin/exampled"),
            part(0x1_0000_4000, 0x8000, "/usr/local/bin/exampled"),
            part(0x1_0100_0000, 0x4000, "/private/tmp/odd.dylib"),
            part(0x1_0200_0000, 0x4000, "/usr/local/bin/exampled"),
        ]);
        assert_eq!(modules.len(), 2);
        assert_eq!(
            (modules[0].name.as_str(), modules[0].base, modules[0].size),
            ("exampled", 0x1_0000_0000, 0x10000)
        );
        assert_eq!(
            (modules[1].name.as_str(), modules[1].path.as_str()),
            ("odd.dylib", "/private/tmp/odd.dylib")
        );
    }

    /// Prints how many processes and modules this Mac has, and how many
    /// processes would not be read.
    #[test]
    #[ignore]
    #[cfg(target_os = "macos")]
    fn real() {
        let started = std::time::Instant::now();
        let listed = all().unwrap();
        let read = listed.iter().filter(|(_, _, modules)| modules.is_ok());
        let modules: usize = read
            .clone()
            .map(|(_, _, modules)| modules.as_ref().unwrap().len())
            .sum();
        let empty = read
            .clone()
            .filter(|(_, _, modules)| modules.as_ref().unwrap().is_empty())
            .count();
        println!(
            "processes {} read {} with none {} modules {} in {:?}",
            listed.len(),
            read.count(),
            empty,
            modules,
            started.elapsed()
        );
        let mut reasons = std::collections::BTreeMap::new();
        for (_, _, modules) in &listed {
            if let Err(why) = modules {
                *reasons.entry(why.clone()).or_insert(0u32) += 1;
            }
        }
        println!("{reasons:?}");
        if let Ok(pid) = std::env::var("FS_MODULES_PID") {
            let pid: u32 = pid.parse().unwrap();
            for (_, _, modules) in listed.iter().filter(|(one, _, _)| *one == pid) {
                for module in modules.as_ref().unwrap() {
                    println!("MODULE {} {:#x} {}", module.path, module.base, module.size);
                }
            }
        }
    }
}
