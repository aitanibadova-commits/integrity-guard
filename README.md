# 🧷 integrity-guard

**File integrity monitoring in modern C++: know when a file on your server changes.**
A small, dependency-free take on Tripwire / AIDE, with a hand-written SHA-256 and a baseline signed with HMAC.

![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?logo=cplusplus&logoColor=white)
![CMake](https://img.shields.io/badge/CMake-064F8C?logo=cmake&logoColor=white)
![CI](https://github.com/aitanibadova-commits/integrity-guard/actions/workflows/ci.yml/badge.svg)
![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)

```text
$ export IG_KEY="$(openssl rand -hex 32)"
$ sudo -E ig init /etc -o /var/lib/ig/etc.ig -k IG_KEY -x "*.cache" -x "ssl/certs/**"
baseline: 1642 files, 5310 KiB, 37 excluded -> /var/lib/ig/etc.ig (signed)

# ... a week later ...
$ sudo -E ig check /etc -b /var/lib/ig/etc.ig -k IG_KEY
[modified] passwd  sha256 8f1c2a9b04de… -> 51e0c77a3f12…
[added] cron.d/updater
[permissions] sudoers  0440 -> 0666 (world-writable!)
[removed] ssh/sshd_config.d/hardening.conf
1643 files checked, 4 change(s), baseline signature valid
```

## Why

After a break-in, attackers usually change files: they add a user to `/etc/passwd`, drop a cron job,
replace a binary with a trojaned one, or make something setuid. Integrity monitoring catches exactly that
by comparing the current state of the system with a known-good snapshot.

## Features

- **Detects** added, removed and modified files, permission changes (and calls out new **setuid**
  and **world-writable** bits), symlinks pointing somewhere else, and touched-but-unchanged files.
- **SHA-256 written from scratch** (FIPS 180-4), checked against the NIST vectors, including
  the one-million-`a` test fed in odd-sized chunks.
- **Tamper-evident baseline.** With `--key-env`, the baseline is signed with HMAC-SHA256 (RFC 2104,
  checked against RFC 4231 vectors). An attacker who edits the baseline to hide their change makes
  `check` fail with exit code 3. The MAC is compared in constant time.
- **Fast.** Files are hashed by a thread pool; the directory walk and the comparison are a single pass each.
  The comparison is a merge of two sorted maps, O(n).
- **Glob excludes**: `*.log`, `cache/**`, `**/*.tmp`, `file?.txt`.
- **Cron / CI friendly**: exit codes and `--json` output.
- **Hardened build**: stack protector, `_FORTIFY_SOURCE`, full RELRO, PIE. CI also runs the tests under
  AddressSanitizer + UBSan.

## Build

```bash
git clone https://github.com/aitanibadova-commits/integrity-guard && cd integrity-guard
cmake -S . -B build && cmake --build build -j
ctest --test-dir build        # or ./build/ig_tests
sudo cmake --install build    # installs `ig` to /usr/local/bin
```

Needs a C++20 compiler (GCC 11+ or Clang 14+) and CMake 3.16+. Linux and macOS.

## Usage

```text
ig init  <dir> -o <baseline>   [options]   record the current state
ig check <dir> -b <baseline>   [options]   compare against the baseline
ig hash  <file>...                         print SHA-256 of files

  -x, --exclude <glob>   skip matching paths (repeatable)
  -k, --key-env <VAR>    sign / verify the baseline with HMAC-SHA256, key read from $VAR
  -j, --threads <n>      hashing threads (default: all cores)
      --json             machine-readable output
      --follow           follow directory symlinks
```

| Exit code | Meaning |
|---|---|
| `0` | nothing changed |
| `1` | changes found |
| `2` | error (bad arguments, unreadable baseline…) |
| `3` | **the baseline signature is invalid**, someone edited it |

### Run it every night

```bash
# /etc/cron.d/integrity-guard
IG_KEY=...your key...
30 3 * * * root ig check /etc -b /var/lib/ig/etc.ig -k IG_KEY --json > /var/log/ig/$(date +\%F).json || logger -p auth.alert "integrity-guard: changes in /etc"
```

Keep the key **off the machine** if you can (in a secrets manager or on the host that runs the check over SSH):
anyone who has both the key and root can re-sign a forged baseline.

## Baseline format

Plain text, so it can be diffed and kept in git:

```text
#integrity-guard v1
#root /etc
8f1c2a9b04de...   2287   100644   1765290000   passwd
-                 0      120777   1765290000   localtime	-> /usr/share/zoneinfo/Asia/Baku
#hmac 3b4c...
```

Fields: SHA-256 (or `-` for symlinks), size, mode in octal, mtime, path, optional symlink target.
The HMAC covers every byte above it.

## How it works

```mermaid
flowchart LR
    A[recursive directory walk<br/>lstat, excludes] --> B[job list]
    B --> C1[worker 1<br/>SHA-256]
    B --> C2[worker 2<br/>SHA-256]
    B --> C3[worker N<br/>SHA-256]
    C1 & C2 & C3 --> D[snapshot<br/>sorted map path → record]
    E[baseline file] -->|verify HMAC| F[snapshot]
    D & F --> G[merge-compare O&#40;n&#41;]
    G --> H[report: text / JSON + exit code]
```

```
include/ig/sha256.hpp   SHA-256, HMAC-SHA256, constant-time compare
src/sha256.cpp
include/ig/baseline.hpp scanning, baseline format, comparison
src/baseline.cpp
src/main.cpp            command line
tests/test_main.cpp     10 tests with a tiny built-in runner
```

## Performance

On a 2-core cloud VM, 4089 files / 1.1 GB (`/usr/lib/x86_64-linux-gnu`): **~8 s** for `ig init`.
That is slower than `sha256sum`, which uses the CPU's SHA extensions; this implementation is portable C++
(~200 MB/s per core). Using the SHA-NI instructions is on the roadmap.

## Roadmap

- [ ] SHA-NI / ARMv8 crypto acceleration
- [ ] watch mode with inotify for instant alerts
- [ ] track owner / group and extended attributes

## License

MIT
