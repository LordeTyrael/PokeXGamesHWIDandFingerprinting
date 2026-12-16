# PokeXGames: HWID Collection & Fingerprinting

PokeXGames is a heavily customized PokeTibia (an OTClient-based Pokémon MMO). Its client, `pxgme.exe` (x86-64 Windows PE, ~20 MB, MSVC C++ with SDL2/OpenGL, statically linked OpenAL Soft and OpenSSL), silently collects hardware metrics from the host machine and derives a Hardware Identifier (HWID) used for device locking / license binding.

This document describes the full pipeline: what is collected, how it is hashed, how the Lua scripts consume it, and what it takes to change or forge an HWID.

## 1. The Formula

```
HWID = SHA1_raw( hex(SHA1( CPU ‖ OS ‖ UserName ‖ RAM ‖ VolSerial ‖ CompName ‖ MachineGuid )) ‖ SALT )
```

- First pass: SHA-1 of the serialized metrics → **40-char lowercase hex string**
- Append the 16-byte static salt → 56-byte string
- Second pass: SHA-1 of that → final **20-byte raw digest**
- Salt (hardcoded, unchanged across builds):

```
M24i1HcW18(&Nlve
```

Hashing is statically linked OpenSSL SHA-1. MD5, SHA-256 and SHA-512 are linked and exposed to Lua, but **not used** for HWID.

## 2. The Seven Metrics

Collected in this exact order (order matters):

| # | Metric | Source |
|---|--------|--------|
| 1 | CPU name | Registry `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0` → `ProcessorNameString` |
| 2 | OS version | `GetVersionExA` + `GetNativeSystemInfo` → `"Windows 8 (build 9200), 64-bit"`: no compatibility manifest, so Windows shims `GetVersionExA` to 6.2.9200 on every modern Windows; only the 32/64-bit suffix reflects the real machine |
| 3 | Windows username | `GetUserNameW`, converted to UTF-8 |
| 4 | Total physical RAM | `GlobalMemoryStatusEx` → `ullTotalPhys` |
| 5 | C: volume serial | `GetVolumeInformationA("c:\\")`, then `(serial >> 16) + serial`, truncated to 16 bits |
| 6 | Computer name | `GetComputerNameA`, falls back to `GetUserNameA` if empty |
| 7 | MachineGuid | Registry `HKLM\SOFTWARE\Microsoft\Cryptography` → `MachineGuid` |

Strings and numbers are appended to a `std::ostringstream` via `operator<<`; the numbers (RAM as 64-bit, volume serial as 16-bit) go in as integers into a stream set to `std::hex`, so they land as lowercase hex with no `0x` and no padding (`34282184704` → `7fb60a000`, `21569` → `5441`). No separators, pure concatenation. The resulting hex is cached for the lifetime of the process.

A MAC collector (`GetAdaptersInfo`) exists and is exposed to Lua as `g_platform.getMacHash()`, but is **not** part of the HWID chain: it folds the adapter MAC bytes into a 32-bit integer and only shows up in the analytics report.

## 3. Hash Engine Details

One dual-mode function does both passes (MSVC x64 calling convention):

| Parm | Register | Meaning |
|------|----------|---------|
| output `std::string*` | RCX | result written here |
| context | RDX | passed through, unused |
| input `std::string*` | R8 | data to hash (`+0x00` = char* data, `+0x08` = length) |
| mode | R9 | `0` = 40-char lowercase hex output, `1` = raw 20-byte digest |

- Pass 1 (aggregator) runs in mode `0`; pass 2 (salt appender) appends the salt and runs in mode `1`.

The same engine is registered in Lua as `g_crypt.sha1`, and the aggregator itself as `g_crypt.getMachineGUID()`.

## 4. What the Lua Scripts Do With It

`g_crypt.getMachineGUID()` (the unsalted 40-char hex) is the "machine id" the scripts send; `g_platform.getMachineGUID()` is a different thing: the raw registry `MachineGuid`.

`g_crypt.getMachineUUID()` returns a 16-byte device UUID encrypted with the HWID; `g_crypt.setMachineUUID(token)` decrypts and validates it. The token is persisted in `mydata/settings.otml` (`uuid: ...`, 28 Base64 chars = 4-byte checksum + 16-byte UUID). If it does not decrypt under the current HWID, the client generates a new UUID (`parse_hex(SHA1_hex(hex40 ‖ 16 random bytes)[0:32])`, random from C++ `<random>`, not a CSPRNG) and saves it.

`g_crypt.encrypt()` / `decrypt()` apply the same construction to arbitrary data and are used to store `login_account` / `login_password` in `settings.otml`; `g_crypt.genUUID()` returns a random 36-char UUID string. Base64, XOR and MD5/SHA-1/256/512 are exposed too.

```
encrypt(data) = base64( (adler32_le32(data) ‖ data) XOR HWID[0..19] )
decrypt(token) = XOR the whole token with the repeating 20-byte key; returns "" unless the Adler-32 matches
```

The login packet (`protocolgame.lua`) carries the UUID token and the machine name (32 chars); the analytics "Machine" report (`stats.lua`) sends the 40-char id, the UUID token, the individual metrics, the MAC and volume hashes and the build info.

## 5. Reproducing / Inspecting with Frida

`hwidhook.js` hooks the hash engine (`base + 0x47ad70`; rebase per patch), the aggregator (`base + 0x47b510`), the salt appender (`base + 0x47bd60`) and the `operator<<` inserts (`base + 0xed9580` strings, `base + 0xd0dd00` u64, `base + 0xd0d8c0` u16). It logs each engine call with mode, input and output (40-char hex in mode 0, 20 raw bytes in mode 1) and the 7 metric inserts in order. For the HWID chain the engine fires twice: mode 0 on the concatenated metrics, mode 1 on `<40-char hex>M24i1HcW18(&Nlve`. Other calls come from `g_crypt.sha1`.

`runhook.py` spawns `pxgme.exe` with the install folder as cwd, loads `hwidhook.js`, waits for both HWID passes and for `Running...` in the client log, then kills the process. Events are written to `hook_out.jsonl`. Requires Frida (tested on Python 3.14, Frida 17.27).

```
py -3.14 runhook.py            # --exe, --timeout 40, --keep
```

## 6. Security Properties

- **Deterministic per machine**, resistant to casual tampering: reproducing it requires all 7 metrics, the exact order, the hex-encode step, and the salt.
- **But everything is spoofable with admin rights**: every metric is a registry value or an API return (see §7), and a patched client can return any HWID it likes.
- **SHA-1 is cryptographically weak** (SHAttered, 2017), and the double-hash adds no protection once the salt is known; the construction is fully known and static across builds.
- The HWID doubles as a **symmetric XOR key** for `encrypt`/`decrypt` and the UUID token. That is obfuscation, not encryption: Adler-32 is not a MAC, and one known plaintext recovers the 20-byte key.
- **What leaves the client**: the 40-char hex, the encrypted UUID token, and (analytics) the individual metrics. The raw 20-byte HWID itself is never transmitted.

## 7. What Changes Your HWID

SHA-1 has the avalanche property: **flip one bit in any metric and the final HWID is a completely different 20 bytes.** There is no similarity between the old and new token: the server can only track "HWID changed again", never *which* metric changed.

Every metric is just a registry value or an API return, so any of them can be overwritten with a one-line script or an API hook: `MachineGuid` is a single `Set-ItemProperty`, volume serial / computer name / username are the same. The table below is only what changes them *by accident*:

| Metric | Changes on its own when you... |
|--------|--------------------------------|
| CPU name | replace the CPU |
| OS version + build | nothing (pinned at 6.2.9200, see §2) |
| Username | rename/create the Windows user |
| Total RAM | add/remove a RAM stick |
| C: volume serial | format or replace the C: drive |
| Computer name | rename the PC |
| MachineGuid | clean install / Reset this PC (in-place upgrade keeps it) |

Consequences:

- **Fragile for legit players**: any of those accidental changes produces a brand-new HWID, and with it a new device UUID (the stored `uuid` token stops decrypting) and unreadable saved logins.
- **Trivial to rotate deliberately**: as an anti-ban mechanism it only stops people who don't know this.
