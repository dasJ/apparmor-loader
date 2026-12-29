# apparmor-loader

Makes the AppArmor profiles loaded in the kernel match a directory of profile
files, touching only what actually changed.

It compiles every profile file with `apparmor_parser`, compares the result
against what the kernel has loaded, and then:

- **loads** profiles that are missing,
- **replaces** profiles whose compiled policy differs,
- **unloads** every loaded profile that is not defined in the directory,
- leaves unchanged profiles alone.

> **Warning:** the directory is treated as the complete set of profiles for the
> system. Profiles loaded by anything else (Docker, LXC, libvirt, snap, manual
> `apparmor_parser` calls) are unloaded. Processes confined by an unloaded
> profile keep running, but unconfined.

## Usage

```
apparmor-loader <profile-dir> [apparmor_parser arguments...]
```

- `<profile-dir>` is a directory of AppArmor profile files. Every regular file
  directly inside it is compiled; subdirectories are ignored.
- All remaining arguments are passed to `apparmor_parser` unchanged, before the
  loader's own flags. Use them for include paths and the config file.

Example:

```sh
apparmor-loader /run/current-system/apparmor \
    --config-file /dev/null \
    --Include /path/to/apparmor.d \
    --Include /path/to/abstractions
```

Loading, replacing and unloading need `CAP_MAC_ADMIN` (in practice: root).
A dry run works as an unprivileged user.

### Environment

| Variable | Effect |
|---|---|
| `APPARMOR_DRY_RUN=1` | Compile and compare, log what would be done, change nothing. |
| `RUST_LOG` | Log level (`info`, `debug`, ...). At `info`, every planned load, replace and unload is logged. |

`apparmor_parser` is found through `PATH`, but is itself run with an empty
environment.

### Exit status

- `0`: the kernel state matches the directory (or the dry run finished).
- non-zero: a profile failed to compile, a profile name is defined in two
  files, or a load/unload failed.

Compile errors and duplicate names are detected before anything is changed, so
a broken profile never leads to a half-applied state. Failures while loading or
unloading are logged and the remaining profiles are still processed.

## How it works

1. **Compile.** For each file, `apparmor_parser -N` lists the profile names and
   `apparmor_parser -c0 -S` produces the uncompressed binary policy. The loader
   takes the SHA-256 of that binary.
2. **Read the kernel state.** Each directory in
   `/sys/kernel/security/apparmor/policy/profiles/` has a `name` file with the
   real profile name and a `raw_sha256` file with the SHA-256 of the binary
   policy the profile was loaded from.
3. **Compare.** A file is loaded if any of its profiles is missing or has a
   different `raw_sha256`. All profiles from one file share one hash, because
   the file is loaded as a single blob.
4. **Apply.** Unloads go to `.remove` (one profile name per write), loads and
   replacements to `.replace` (one blob per write). The binary that was hashed
   is the binary that is written, so each file is compiled only once and the
   next run sees it as unchanged.

### Compression

If the kernel advertises `features/policy/compressed_load`, blobs are sent
zstd-compressed in the same format `apparmor_parser` uses:

| Bytes | Content |
|---|---|
| 0 | `0x01` |
| 1 | zstd compression level |
| 2-7 | zero |
| 8... | one zstd frame of the binary policy |

The level is 10, clamped to the kernel's
`raw_data_compression_level_min`/`_max`. `raw_sha256` is always the hash of the
uncompressed policy, so compression does not affect change detection. If
compression fails, the blob is sent uncompressed.

This header layout was worked out by comparing `apparmor_parser` 5.0.2 output,
not taken from documentation.

## Requirements

- Linux with AppArmor enabled and securityfs mounted at `/sys/kernel/security`.
- A kernel that exports binary policy (`raw_sha256` must exist for loaded
  profiles).
- `apparmor_parser` in `PATH`, with support for `-c0` (zstd compression level).

## Limitations

- Only the root policy namespace is managed.
- Hats and child profiles are not compared on their own. They live in the same
  blob as their parent, so they are covered by the parent's hash.
- The `apparmor_parser` policy cache is not used; every run compiles every
  file.
- Replacing a profile updates running processes confined by it. Loading a
  profile does not confine processes that are already running.
