#![deny(clippy::pedantic)]
#![allow(clippy::too_many_lines)]

use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use log::{debug, error, info, warn};
use sha_256::Sha256;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::fs::File;
use std::io::ErrorKind;
use std::io::Write;
use std::process::Command;
use std::process::Stdio;
use std::process::exit;

/// A single file containing profiles
#[derive(Debug, PartialEq, Eq)]
struct AppArmorProfileFile {
    /// The absolute path of this profile
    path: String,
    /// The profiles in this file
    profile_names: Vec<String>,
    /// The hash of the binary representation of this file
    hash: String,
    /// The profile as binary
    binary: Vec<u8>,
}

/// A single loaded profile
#[derive(Debug)]
struct LoadedProfile {
    /// The absolute path of this profile in sysfs
    path: String,
    /// The profile name
    profile_name: String,
    /// The hash of the binary representation of this profile
    hash: String,
}

/// Runs `apparmor_parser` with the default includes
fn run_aa_parser_binary(cmdline: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new("apparmor_parser")
        .args(cmdline)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .env_clear()
        .output()?;
    if !output.status.success() {
        return Err(anyhow!(
            "apparmor_parser failed with exit code {}",
            output.status.code().unwrap_or(-1)
        ));
    }

    Ok(output.stdout)
}

/// Runs `apparmor_parser` with the default includes but returns a string
fn run_aa_parser_string(cmdline: &[&str]) -> Result<String> {
    match str::from_utf8(&run_aa_parser_binary(cmdline)?) {
        Ok(s) => Ok(s.to_string()),
        Err(e) => Err(anyhow!("apparmor_parser did not return utf8: {e}")),
    }
}

/// Given a profile file, parses it and returns the metadata
fn parse_profile_file(path: &str, aa_parser_cmdline: &[&str]) -> Result<AppArmorProfileFile> {
    let mut cmdline = aa_parser_cmdline.to_owned();
    cmdline.extend(&["-N", path]);
    let profile_names = run_aa_parser_string(&cmdline)?
        .split('\n')
        .map(str::to_string)
        .filter(|line| !line.is_empty() && !line.contains("//"))
        .collect::<_>();

    let mut sha = Sha256::new();
    let mut cmdline = aa_parser_cmdline.to_owned();
    cmdline.extend(&["-c0", "-S", path]);
    let binary = run_aa_parser_binary(&cmdline)?;
    let hash = hex::encode(sha.digest(&binary));
    Ok(AppArmorProfileFile {
        path: path.to_string(),
        profile_names,
        hash,
        binary,
    })
}

/// Parses all profile files in a directory
fn parse_profile_files(
    dir: &str,
    aa_parser_cmdline: &Vec<&str>,
) -> Result<Vec<AppArmorProfileFile>> {
    let mut profile_files = vec![];
    let mut failed = 0;
    for entry in fs::read_dir(dir).with_context(|| format!("Failed to read {dir}"))? {
        let path = entry?.path();
        if !path.is_file() {
            continue;
        }
        let path = path
            .to_str()
            .ok_or_else(|| anyhow!("Non-UTF-8 path: {}", path.display()))?;
        match parse_profile_file(path, aa_parser_cmdline) {
            Ok(profile_file) => profile_files.push(profile_file),
            Err(e) => {
                error!("Failed to parse {path}: {e}");
                failed += 1;
            }
        }
    }
    if failed > 0 {
        return Err(anyhow!("{failed} profile file(s) failed to parse"));
    }
    Ok(profile_files)
}

/// Parses a loaded profile given its sysfs path
fn parse_loaded_profile(path: &str) -> Result<LoadedProfile> {
    let profile_name = fs::read_to_string(format!("{path}/name"))?;
    let profile_name = profile_name.trim().to_string();
    let hash = fs::read_to_string(format!("{path}/raw_sha256"))?;
    let hash = hash.trim().to_string();
    Ok(LoadedProfile {
        path: path.to_string(),
        profile_name,
        hash,
    })
}

/// Finds all loaded profiles, keyed by the profile name
fn loaded_profiles() -> Result<HashMap<String, LoadedProfile>> {
    let mut err = None;
    let profile_files = fs::read_dir("/sys/kernel/security/apparmor/policy/profiles")?
        .flat_map(|entry| entry.map(|e| e.path()))
        .filter(|entry| entry.is_dir())
        .filter_map(|entry| entry.to_str().map(ToString::to_string))
        .filter_map(|path| {
            let profile = parse_loaded_profile(&path)
                .inspect_err(|e| err = Some(anyhow!("Failed to parse loaded profile: {e}")))
                .ok()?;
            let name = profile.profile_name.clone();
            Some((name, profile))
        })
        .collect::<HashMap<_, _>>();
    match err {
        Some(e) => Err(e),
        None => Ok(profile_files),
    }
}

fn find_profiles_in_use() -> Result<HashSet<String>> {
    let mut out = HashSet::new();
    for entry in fs::read_dir("/proc")? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                warn!("Failed to read entry from /proc: {e}");
                continue;
            }
        };
        // Filters out non-pid entries
        let Ok(pid) = entry
            .file_name()
            .to_str()
            .unwrap_or_default()
            .parse::<u64>()
        else {
            continue;
        };
        // Find path in procfs
        let path = entry.path();
        let Some(path) = path.to_str() else {
            warn!("Failed to get path of proc entry");
            continue;
        };
        // Find profile
        let tasks = match fs::read_dir(format!("{path}/task")) {
            Ok(tasks) => tasks,
            Err(e) => {
                // Process died while we were reading the threads
                if e.kind() != ErrorKind::NotFound {
                    warn!("Failed to list tasks of {path}: {e}");
                }
                continue;
            }
        };
        for entry in tasks {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    warn!("Failed to read task entry from /proc: {e}");
                    continue;
                }
            };
            // Filters out non-tid entries
            let Ok(tid) = entry
                .file_name()
                .to_str()
                .unwrap_or_default()
                .parse::<u64>()
            else {
                continue;
            };
            // Find path in procfs
            let path = entry.path();
            let Some(path) = path.to_str() else {
                warn!("Failed to get path of proc entry");
                continue;
            };
            let label = match fs::read_to_string(format!("{path}/attr/apparmor/current"))
                .or_else(|_| fs::read_to_string(format!("{path}/attr/current")))
            {
                Ok(profile) => profile,
                Err(e) => {
                    if e.kind() == ErrorKind::NotFound {
                        continue; // No message, this is a race
                    }
                    warn!("Failed to find profile of thread {tid} of {pid}: {e}");
                    continue;
                }
            };
            let label = label.trim_end();
            // Strip the trailing " (mode)", names themselves may contain spaces
            let label = match label.rfind(" (") {
                Some(idx) if label.ends_with(')') => &label[..idx],
                _ => label,
            };
            for profile in label
                .split("//&") // stacked profiles
                .filter(|component| *component != "unconfined" && !component.starts_with(':'))
                // children and hats
                .map(|component| component.split("//").next().unwrap_or(component))
            {
                debug!("Process {pid} (thread {tid}) uses profile {profile}");
                out.insert(profile.to_string());
            }
        }
    }
    Ok(out)
}

/// Returns the zstd compression level `AppArmor` expects profiles to be loaded, trying to get to 10
fn zstd_compression_level() -> i32 {
    if fs::read_to_string("/sys/kernel/security/apparmor/features/policy/compressed_load")
        .unwrap_or(String::from("no\n"))
        == "yes\n"
    {
        // Clamp the compression level
        let min =
            fs::read_to_string("/sys/kernel/security/apparmor/raw_data_compression_level_min")
                .unwrap_or(String::from("0"));
        let min = min.trim();
        let min = str::parse::<i32>(min).unwrap_or_default();

        let max =
            fs::read_to_string("/sys/kernel/security/apparmor/raw_data_compression_level_max")
                .unwrap_or(String::from("0"));
        let max = max.trim();
        let max = str::parse::<i32>(max).unwrap_or_default();

        let compression = 10.clamp(min, max);
        debug!("Clamped compression between {min} and {max} to {compression}");
        compression
    } else {
        0
    }
}

/// Given a compression level, compresses a blob with zstd for the kernel
fn compress_kernel_blob(binary: &[u8], compression_level: i32) -> Result<Vec<u8>> {
    if compression_level == 0 {
        Ok(binary.to_vec())
    } else {
        let mut blob = vec![1, u8::try_from(compression_level)?, 0, 0, 0, 0, 0, 0];
        blob.extend(zstd::bulk::compress(binary, compression_level)?);
        Ok(blob)
    }
}

fn main() -> Result<()> {
    env_logger::builder()
        .format_timestamp(None)
        .format_target(false)
        .format_file(true)
        .format_line_number(true)
        .init();

    let aa_cmdline = std::env::args().skip(2).collect::<Vec<_>>();
    let aa_cmdline = aa_cmdline.iter().map(String::as_str).collect::<Vec<_>>();

    // Find filesystem profiles
    let profile_files = parse_profile_files(
        &std::env::args()
            .nth(1)
            .ok_or(anyhow!("Profile directory not specified"))?,
        &aa_cmdline,
    )?;
    debug!("Found {} files", profile_files.len());
    let mut expected_profile_names = HashMap::new();
    for profile_file in &profile_files {
        if profile_file.profile_names.is_empty() {
            warn!("{} contains no profiles", profile_file.path);
        }
        for profile_name in &profile_file.profile_names {
            if let Some(other) = expected_profile_names.insert(profile_name, &profile_file.path) {
                error!(
                    "Profile {profile_name} is defined in both {other} and {}",
                    profile_file.path
                );
                exit(1);
            }
        }
    }
    // Find kernel profiles
    let loaded_profiles = loaded_profiles()?;
    debug!("Found {} profiles in the kernel", loaded_profiles.len());

    let mut profiles_to_unload = vec![];
    let mut profiles_to_load = vec![];
    let mut profiles_in_use = None;
    // Unload unknown profiles
    for profile_name in loaded_profiles
        .keys()
        .filter(|profile_name| !expected_profile_names.contains_key(profile_name))
    {
        let profiles = if let Some(ref p) = profiles_in_use {
            p
        } else {
            let p = find_profiles_in_use()?;
            profiles_in_use = Some(p);
            profiles_in_use.as_ref().unwrap()
        };
        if profiles.contains(profile_name) {
            info!("Profile {profile_name} is still in use, not unloading");
        } else {
            info!("Need to unload {profile_name}");
            profiles_to_unload.push(profile_name);
        }
    }

    // Load missing profiles
    for profile_file in &profile_files {
        for profile_name in &profile_file.profile_names {
            if !loaded_profiles.contains_key(profile_name)
                && !profiles_to_load.contains(&profile_file)
            {
                info!("Need to load {profile_name}");
                profiles_to_load.push(profile_file);
            }
        }
    }

    // Replace changed profiles
    for loadable_profile in &profile_files {
        for profile_name in &loadable_profile.profile_names {
            let Some(loaded_profile) = loaded_profiles.get(profile_name) else {
                debug!("{profile_name} is not loaded in the kernel - maybe we will load it?");
                continue;
            };
            if loadable_profile.hash == loaded_profile.hash {
                debug!("Skipping {profile_name} since it's unchanged");
                continue;
            }
            if profiles_to_load.contains(&loadable_profile) {
                debug!(
                    "Not replacing {} because we will load it freshly anyway",
                    loaded_profile.path
                );
                continue;
            }

            info!("Need to replace {profile_name}");
            profiles_to_load.push(loadable_profile);
        }
    }

    if std::env::var("APPARMOR_DRY_RUN").unwrap_or(String::from("0")) == "1" {
        return Ok(());
    }

    let mut okay = true;
    // Unload pass
    for profile_name in profiles_to_unload {
        let mut f = match File::options()
            .write(true)
            .open("/sys/kernel/security/apparmor/.remove")
        {
            Ok(f) => f,
            Err(e) => {
                warn!("Failed to open the .remove file, no more profiles will be unloaded: {e}");
                okay = false;
                break;
            }
        };
        match f.write(profile_name.as_bytes()) {
            Ok(bytes) => {
                if bytes != profile_name.len() {
                    warn!("Short write while unloading {profile_name}");
                    okay = false;
                }
            }
            Err(e) => {
                warn!("Failed to unload {profile_name}: {e}");
                okay = false;
            }
        }
    }

    // Load/Replace pass
    let compression_level = if profiles_to_load.is_empty() {
        0
    } else {
        zstd_compression_level()
    };
    for profile in profiles_to_load {
        let mut f = match File::options()
            .write(true)
            .open("/sys/kernel/security/apparmor/.replace")
        {
            Ok(f) => f,
            Err(e) => {
                warn!("Failed to open the .replace file, no more profiles will be replaced: {e}");
                okay = false;
                break;
            }
        };
        let mut blob =
            compress_kernel_blob(&profile.binary, compression_level).unwrap_or_else(|e| {
                warn!("Failed to compress blob, continuing without compression: {e}");
                profile.binary.clone()
            });
        if blob.len() > profile.binary.len() {
            blob.clone_from(&profile.binary);
        }
        match f.write(&blob) {
            Ok(bytes) => {
                if bytes != blob.len() && bytes != profile.binary.len() {
                    warn!(
                        "Short write while replacing {}",
                        profile
                            .profile_names
                            .first()
                            .map_or("[unknown profile]", |v| v)
                    );
                    okay = false;
                }
            }
            Err(e) => {
                warn!(
                    "Failed to replace {}: {e}",
                    profile
                        .profile_names
                        .first()
                        .map_or("[unknown profile]", |v| v)
                );
                okay = false;
            }
        }
    }

    if okay {
        Ok(())
    } else {
        error!("Errors occurred while modifying AppArmor state");
        exit(1);
    }
}
