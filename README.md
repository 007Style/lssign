<div align="center">

# ✍️ lssign

### *Who vouches for the programs running on your machine?*

![Version](https://img.shields.io/badge/version-1.0.0-blue)
![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)
![Go](https://img.shields.io/badge/built%20with-Go-00ADD8)
[![Download](https://img.shields.io/badge/%E2%AC%87%EF%B8%8F%20Download-latest%20release-brightgreen)](https://github.com/007Style/lssign/releases/latest)

**Every program on your computer is signed by somebody. Or nobody. Let's check. 🧾**

</div>

---

## ✨ What is lssign?

`lssign` looks at every running process and tells you **who signed it**: Apple, an identified developer, the App Store, a developer's own test certificate, nobody at all, or an *ad-hoc* signature that proves nothing. It also reports **hardened runtime** and (on macOS) **notarization**. It is a fast, honest way to spot the odd one out.

- Classifies each process: `developer-id`, `app-store`, `development`, `adhoc`, `unsigned`, `invalid`, `missing`
- `-u` shows **only** the suspicious ones and exits `1` if there are any — easy to script
- `-n` adds **notarization** status via Gatekeeper
- Checks each distinct program once, in parallel — a full machine scan takes about two seconds
- Hides Apple/Microsoft system software by default so the interesting stuff is on top; `-a` shows everything

---

## 🖥️ Platform support

| Platform | Support | Notes |
|---|---|---|
| macOS | ✅ Full | codesign and spctl (built in), including hardened runtime and notarization |
| Linux | ❌ n/a | Linux has no standard for signing programs, so the tool says so and exits 2 |
| Windows | 🟡 Partial | Authenticode signature status and signer name via PowerShell; no notarization or hardened-runtime concept |

> Honest status: each build is cross-compiled for all six targets (macOS / Linux / Windows × amd64 / arm64), but it is **only run live on the platform marked as tested** in the release notes. Platforms marked Partial/n/a say so at runtime instead of failing mysteriously.

## 🎭 When you would reach for it

| Situation | What happens |
|---|---|
| 🕵️ "Is anything weird running on my Mac?" | `lssign -u` shows unsigned, ad-hoc-signed and tampered programs and nothing else. |
| 📦 You just installed something from a stranger's GitHub. | `lssign -n -c theapp` tells you whether it is signed, by whom, and notarized. |
| 🗑️ A program is running but its file is gone. | It shows up as `missing` — a classic sign of something worth investigating. |

---

## ⚡ Install

**Download** a prebuilt binary from the [latest release](https://github.com/007Style/lssign/releases/latest) — no runtime required:

| Platform | File |
|---|---|
| macOS (Apple Silicon) | `lssign-1.0.0-darwin-arm64.tar.gz` |
| macOS (Intel) | `lssign-1.0.0-darwin-amd64.tar.gz` |
| Linux (x86-64) | `lssign-1.0.0-linux-amd64.tar.gz` |
| Linux (ARM64) | `lssign-1.0.0-linux-arm64.tar.gz` |
| Windows (x86-64) | `lssign-1.0.0-windows-amd64.zip` |
| Windows (ARM64) | `lssign-1.0.0-windows-arm64.zip` |

```sh
# macOS / Linux example
tar -xzf lssign-1.0.0-darwin-arm64.tar.gz
sudo mv lssign-1.0.0-darwin-arm64/lssign /usr/local/bin/
```

**Or build from source** (Go 1.21+):

```sh
git clone https://github.com/007Style/lssign.git
cd lssign && go build -o lssign .
```

Verify downloads against `SHA256SUMS.txt` in the release.

---

## 🛠️ Usage

```
lssign [-a] [-u] [-n] [-c TEXT] [-p PID] [-j N]
```

| Flag | Description |
|---|---|
| `-a` | Include Apple / Microsoft system software |
| `-u` | Only unsigned, ad-hoc, invalid and missing-file programs; exit 1 if any |
| `-n` | macOS: also check notarization (slower) |
| `-c TEXT` | Process name or path contains TEXT |
| `-p PID` | One process |
| `-j N` | Parallel checks (default 8) |
| `-V / -h` | Version / help |

---

## 📋 Examples

**Third-party software and who signed it**

```sh
lssign
```
```
  PID  PROCESS  SIGNED BY     SIGNER                   TEAM        NOTES
 4089  beeMon   adhoc
 1570  Google Chrome  developer-id  Google LLC (EQHXZ8M8AV)  EQHXZ8M8AV  hardened
```

**Only the suspicious ones (and a script-friendly exit code)**

```sh
lssign -u && echo "all clear"
```

**Signed *and* notarized?**

```sh
lssign -n -c chrome
```
```
1570  Google Chrome  developer-id  Google LLC (EQHXZ8M8AV)  EQHXZ8M8AV  hardened, notarized
```

---

## 🔍 How it works

```
lssign
  │
  ├─ macOS    ps → unique executable paths → codesign -dvv (parallel)
  │             Authority= chain → Apple / Developer ID / App Store / development
  │             Signature=adhoc, 'not signed at all', 'invalid signature'
  │             -n: spctl -a -vv  →  'source=Notarized Developer ID'
  └─ Windows  Get-Process → Get-AuthenticodeSignature → Valid / NotSigned / HashMismatch
        │
        ▼
  classify → sort worst-first → table
```

---

## ⚠️ Limits (read these)

- **Ad-hoc is not evil.** Programs you compile yourself are ad-hoc signed by the linker. It just means no identity vouches for them.
- Inspection is of the **file on disk**, not the live memory image. A process that was modified in memory after launch is out of scope.
- Processes you cannot inspect are skipped without root; use `sudo` for a full machine scan.
- **Live-tested on macOS** (Developer ID, Apple, ad-hoc and missing-file cases all appeared on a real machine). The Windows Authenticode path is fixture-tested only.

---

## 🧪 Testing

```sh
go vet ./...
go test ./...      # parser tests run on fixtures — no special OS needed
go build -o lssign .
./lssign -h
```

---

## 📁 Project structure

```
lssign/
├── main.go          ← the tool
├── common.go        ← shared helpers (tables, colour, exec)
├── main_test.go     ← parser tests
├── build.sh         ← cross-compile + package for 6 targets
├── LICENSE          ← MIT
└── README.md        ← you are here
```

---

## 🎉 Fun fact

When you build a program on an Apple Silicon Mac, the linker automatically gives it an **ad-hoc** signature, because the CPU refuses to run completely unsigned code. That signature contains no name and vouches for nothing — it is a seal with nobody behind it. Several of this very toolbox's own binaries show up that way.

---

## 🔗 See also

| Tool | What it does |
|---|---|
| [`lsperm`](https://github.com/007Style/lsperm) | Which apps have which privacy permissions (macOS TCC) |
| [`lsrosetta`](https://github.com/007Style/lsrosetta) | Find Intel-only processes translated by Rosetta |
| [`lsboot`](https://github.com/007Style/lsboot) | Audit everything that starts automatically |
| [`lsunix`](https://github.com/007Style/lsunix) | Map unix-domain sockets to the processes on each end |

---

## 📄 License

MIT © 2026 Daneyand. See [LICENSE](LICENSE).

---

<div align="center">

> *From the minds of IBM Bob & Daneyand*

</div>
