# HideandSeek

Hide encrypted messages and files inside images and audio, get them back, and check files for hidden data. Comes as a desktop app and a command line tool for Linux, Windows and macOS.

## Features

- **Desktop app and CLI**: both use the same engine and read each other's files
- **5 carrier formats**: PNG, BMP, JPG/JPEG, WAV, MP3
- **3 encryption algorithms**: XChaCha20-Poly1305, AES-256-GCM, ChaCha20-Poly1305
- **Compression**: zlib, to fit more in
- **Multiple payloads**: several messages and files in one carrier, each with its own password
- **Analyze**: look for signs of data hidden by other tools
- **Sanitize**: save a copy with hidden data destroyed

---

## Table of Contents

- [Installation](#installation)
- [Desktop App](#desktop-app)
- [Shell Setup](#shell-setup)
- [Usage Guide](#usage-guide)
  - [Embed](#embed)
  - [Extract](#extract)
  - [Info](#info)
  - [Sanitize](#sanitize)
  - [Analyze](#analyze)
- [Examples](#examples)
  - [Basic Text Hiding](#basic-text-hiding)
  - [Hiding a File](#hiding-a-file)
  - [Encryption](#encryption)
  - [Compression](#compression)
  - [Multi-Payload Embedding](#multi-payload-embedding)
  - [Inspecting a File](#inspecting-a-file)
  - [Sanitizing a File](#sanitizing-a-file)
  - [Forensic Analysis](#forensic-analysis)
- [Supported Formats](#supported-formats)
- [Encryption Details](#encryption-details)
- [Development](#development)
- [License](#license)

---

## Installation

### Ready-made installers

Every push builds installers for all three systems. On GitHub open **Actions**, pick the latest **Build** run, and download from **Artifacts** (or from **Releases**, once there is one):

| System | Desktop app | Command line tool |
|--------|-------------|-------------------|
| Ubuntu / Debian | `.deb` or `.AppImage` | `hideandseek-cli-linux` |
| CachyOS / Arch | Build it as below, or use the `.AppImage` | `hideandseek-cli-linux` |
| Fedora / openSUSE | `.rpm` | `hideandseek-cli-linux` |
| Windows 10 / 11 | `-setup.exe` or `.msi` | `hideandseek-cli.exe` |
| macOS (Intel and Apple Silicon) | `.dmg` | `hideandseek-cli-macos` |

The installers are not code signed, so Windows SmartScreen and macOS Gatekeeper will warn the first time you open the app.

### CachyOS / Arch: build and install both

```bash
sudo pacman -S --needed base-devel git rust
git clone https://github.com/d4shkova/hideandseek.git
cd hideandseek/packaging/arch
makepkg -si
```

### Ubuntu / Debian: build both

```bash
sudo apt update
sudo apt install build-essential git curl libwebkit2gtk-4.1-dev librsvg2-dev
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
git clone https://github.com/d4shkova/hideandseek.git
cd hideandseek
cargo build --release -p hideandseek -p hideandseek-gui
sudo cp target/release/hideandseek target/release/hideandseek-gui /usr/local/bin/
```

### Windows / macOS: build both

Install Rust from [rustup.rs](https://rustup.rs) (on Windows, also accept the Visual Studio Build Tools it offers), then:

```bash
git clone https://github.com/d4shkova/hideandseek.git
cd hideandseek
cargo build --release -p hideandseek -p hideandseek-gui
```

The programs are in `target/release`. For just the command line tool, plain `cargo build --release` is enough and needs no extra libraries.

### Build an installer yourself

Needs [Node.js](https://nodejs.org) for the packaging tool only:

```bash
cd crates/gui
npx @tauri-apps/cli@2 build
```

---

## Desktop App

Open or drop in an image or audio file, then pick a screen:

- **Hide Data**: hide a message and any number of files in one go. Before saving you see the original beside the result, a map of what changed, measurements, and a SHA-256 hash to copy. The app reads everything back out first, so a result that would not open is never offered.
- **Seek / Extract**: list what is inside a file, unlock it, then copy or save it.
- **Steganalysis**: look for data hidden by any tool.
- **Clean File**: save a copy with hidden data destroyed.
- **Stego Vault**: your files, kept encrypted on this computer. **Hide Data** can store its result here directly, locked with your account password (opens without typing anything) or with a password of its own (the vault marks the file and asks each time, since that password is not stored). Files are listed with what they contain, and can be sorted and searched.
- **History**: what you did to which file. Forgotten when the app closes unless you choose to keep it. Files opened from the vault are left out.
- **Settings**: default encryption and compression, when the app locks itself, whether to keep history, and changing your password or deleting the account.

The first time it starts, the app asks you to create an account: a username and password that exist only on this computer. It asks for them at every start, and again after 10 minutes without activity. The password also locks the vault and **cannot be recovered**; if you forget it, all you can do is delete the account and its vault. If you made a vault before accounts existed, use its master password when creating the account.

The original file is never changed unless you choose to save over it.

How it is locked down:

- Works entirely offline; the window's content policy blocks all network access.
- The window cannot read or write files itself. It can only ask the Rust backend for a fixed list of actions, on files you picked in a system dialog or dropped in.
- Recovered files stay in the backend until you save them. Messages are shown as plain text only.
- Nothing is written to disk except files you save, your username, the encrypted vault, settings you change, and history if you turn on keeping it. (On Linux the web view also creates a few housekeeping files, with nothing about you or your files in them.) Kept history is not encrypted and includes file names, but never passwords, messages or folder locations.
- The vault uses XChaCha20-Poly1305 with a random key, itself locked by your account password through Argon2id. The password is not stored in any form outside the encrypted vault. Names, notes and passwords are encrypted too; only the number of files and their sizes can be seen.
- While locked, the backend refuses everything except signing in. **Lock** keeps unfinished work in memory for your return; **Clear session** forgets the open file and everything revealed, and clears history unless you keep it.
- Signing in protects your vault, not the whole computer. Do not send out files locked with your account password: whoever gets one can try to guess it.

---

## Shell Setup

### Bash

Add the binary to your PATH by adding this to your `~/.bashrc`:

```bash
# Add hideandseek to PATH (if installed to a custom location)
export PATH="$HOME/.cargo/bin:$PATH"

# Optional: create a shorter alias
alias hs='hideandseek'
```

Apply the changes:

```bash
source ~/.bashrc
```

### Zsh

Add the same lines to `~/.zshrc`:

```bash
export PATH="$HOME/.cargo/bin:$PATH"
alias hs='hideandseek'
```

```bash
source ~/.zshrc
```

### Fish

```fish
# ~/.config/fish/config.fish
set -gx PATH $HOME/.cargo/bin $PATH
alias hs='hideandseek'
```

### PowerShell (Windows)

Add to your PowerShell profile (`$PROFILE`):

```powershell
Set-Alias -Name hs -Value hideandseek
```

### Verify Installation

```bash
hideandseek --help
```

---

## Usage Guide

### Embed

Embed a text message or file into a carrier file.

```
hideandseek embed -i <CARRIER> -o <OUTPUT> [-m <MESSAGE> | -f <FILE>]
                  [-e <ENCRYPTION>] [-p <PASSWORD>] [--compress]
```

| Flag | Description |
|------|-------------|
| `-i, --input <FILE>` | Input carrier file (required) |
| `-o, --output <FILE>` | Output file path (required) |
| `-m, --message <TEXT>` | Text message to hide |
| `-f, --file <FILE>` | File to hide |
| `-e, --encryption <ALG>` | Encryption: `xchacha20` (default), `aes256`, `chacha20` |
| `-p, --password <PASS>` | Password. Giving one turns encryption on; with `-e` alone you are prompted |
| `--compress` | Compress the payload before embedding |

> **Note:** You must specify either `--message` or `--file`, but not both. The output must be the same format as the input, except that PNG and BMP can be converted to each other.

> **Tip:** Other users of the machine can see `--password` in the process list, and your shell saves it in its history. Let the tool prompt you, or set `HIDEANDSEEK_PASSWORD`.

### Extract

Extract hidden data from a carrier file.

```
hideandseek extract -i <FILE> [-o <OUTPUT>] [-p <PASSWORD>] [--index <N>]
```

| Flag | Description |
|------|-------------|
| `-i, --input <FILE>` | Input file with hidden data (required) |
| `-o, --output <FILE>` | Output path. If omitted, text is printed and files are saved under their original name in the current folder, never overwriting |
| `-p, --password <PASS>` | Decryption password (will prompt if omitted) |
| `--index <N>` | Extract only the Nth payload (1-based) |

### Info

Inspect a carrier file for hidden payloads.

```
hideandseek info -i <FILE>
```

| Flag | Description |
|------|-------------|
| `-i, --input <FILE>` | File to inspect (required) |

Displays format, capacity, number of hidden payloads, encryption status, and filenames.

> **Note:** This only detects payloads embedded by HideandSeek. It does not detect data hidden by other steganography tools.

### Sanitize

Remove all hidden data from a carrier file.

```
hideandseek sanitize -i <FILE> [-o <OUTPUT>]
```

| Flag | Description |
|------|-------------|
| `-i, --input <FILE>` | File to sanitize (required) |
| `-o, --output <FILE>` | Output path (overwrites input if omitted) |

PNG, BMP and WAV have every lowest bit cleared and extra metadata dropped. JPEG and MP3 have anything after the end of the media cut off, apart from ordinary song tags; metadata inside a JPEG is kept.

### Analyze

Perform forensic analysis on a file to detect steganography from any tool — not just HideandSeek.

```
hideandseek analyze -i <FILE> [--extract <N>] [-o <OUTPUT>]
```

| Flag | Description |
|------|-------------|
| `-i, --input <FILE>` | File to analyze (required) |
| `--extract <N>` | Extract a specific finding by its index (from the analysis report) |
| `-o, --output <FILE>` | Output file path for extracted data |

Checks for:

- HideandSeek and DeepSound payloads
- Data appended after the end of a PNG, JPEG, WAV or MP3
- ZIP, RAR, 7-Zip, gzip, PDF and PNG files buried inside
- Low-bit statistics typical of LSB tools (PNG, BMP, WAV)
- Non-standard PNG chunks and oversized PNG text or JPEG comments

No scan can prove a file is clean. In particular this does not detect tools such as steghide that hide data in JPEG coefficients.

> **Note:** Unlike `info`, which only detects HideandSeek payloads, `analyze` is a general-purpose forensic scanner that looks for steganographic artifacts from many tools.

### Global Flags

| Flag | Description |
|------|-------------|
| `-v, --verbose` | Increase output verbosity |
| `-q, --quiet` | Suppress all non-essential output |

---

## Examples

### Basic Text Hiding

Hide a text message in a PNG image:

```bash
hideandseek embed -i photo.png -o photo_hidden.png -m "This is a secret message"
```

Extract it:

```bash
hideandseek extract -i photo_hidden.png
# Output: This is a secret message
```

### Hiding a File

Hide a PDF document inside a WAV audio file:

```bash
hideandseek embed -i music.wav -o music_hidden.wav -f secret_document.pdf
```

Extract it to a specific path:

```bash
hideandseek extract -i music_hidden.wav -o recovered_document.pdf
```

### Encryption

Hide a message with AES-256-GCM encryption:

```bash
hideandseek embed -i photo.png -o secure.png -m "Top secret" -e aes256 -p "mypassword"
```

Using ChaCha20-Poly1305 (password prompt):

```bash
hideandseek embed -i photo.png -o secure.png -m "Top secret" -e chacha20
# You will be prompted to enter the password securely
```

Using XChaCha20-Poly1305:

```bash
hideandseek embed -i photo.png -o secure.png -m "Top secret" -e xchacha20 -p "strongpass"
```

Extract encrypted data:

```bash
hideandseek extract -i secure.png -p "mypassword"
# Output: Top secret
```

### Compression

Compress a large file before embedding to save space:

```bash
hideandseek embed -i carrier.bmp -o output.bmp -f large_file.txt --compress
```

Combine compression with encryption:

```bash
hideandseek embed -i carrier.bmp -o output.bmp -f large_file.txt --compress -e aes256 -p "pass"
```

> Decompression is automatic during extraction — no extra flags needed.

### Multi-Payload Embedding

Embed multiple files into the same carrier by running embed multiple times on the output:

```bash
# First payload
hideandseek embed -i photo.png -o stacked.png -f secret1.jpg

# Second payload added to the same file
hideandseek embed -i stacked.png -o stacked.png -f secret2.txt -e aes256 -p "pass"
```

Check what's inside:

```bash
hideandseek info -i stacked.png
# Shows 2 payloads with details
```

Extract a specific payload by index:

```bash
hideandseek extract -i stacked.png --index 1 -o recovered1.jpg
hideandseek extract -i stacked.png --index 2 -o recovered2.txt -p "pass"
```

### Inspecting a File

```bash
hideandseek info -i suspicious_image.png
```

Example output:

```
File: suspicious_image.png
Format: PNG
Method: LSB (Least Significant Bit) in pixel channels
Capacity: 786428 bytes (768.0 KB), 740870 bytes free

--- Hidden data detected (2 payloads) ---

[Payload 1]
  Type: File
  Filename: secret.jpg
  Stored size: 45231 bytes
  Compressed: no
  Encrypted: no

[Payload 2]
  Type: Text
  Stored size: 247 bytes
  Compressed: yes
  Encrypted: XChaCha20-Poly1305
```

### Sanitizing a File

Remove all hidden data from a file:

```bash
# Save to a new file
hideandseek sanitize -i suspicious.png -o clean.png

# Overwrite the original
hideandseek sanitize -i suspicious.png
```

Verify the file is clean:

```bash
hideandseek info -i clean.png
# No hidden data detected
```

### Forensic Analysis

Scan a file for steganographic content from any tool:

```bash
hideandseek analyze -i suspicious_image.png
```

Example output:

```
=== Steganographic Analysis Report ===
File: suspicious_image.png
Format: PNG
Size: 482113 bytes

[!] 2048 extra bytes after the PNG image ends (looks like a ZIP archive)  [extract: 1]
[?] ZIP archive signature at offset 0x75341  [extract: 2]
    -> Extracting saves everything from that point to the end of the file
[i] Low-bit statistics show no sign of LSB steganography
    -> Small or scattered payloads can go unnoticed by this test

Summary: 1 high, 1 suspicious, 2 extractable
To extract: hideandseek analyze -i suspicious_image.png --extract <N> -o <output>
```

Extract a detected finding:

```bash
hideandseek analyze -i suspicious_image.png --extract 1 -o appended_data.zip
```

---

## Supported Formats

| Format | Extension | Method | Notes |
|--------|-----------|--------|-------|
| PNG | `.png` | LSB | Embeds in least significant bits of the red, green and blue channels; transparency is untouched |
| BMP | `.bmp` | LSB | Embeds in least significant bits of pixel channels |
| JPEG | `.jpg`, `.jpeg` | Append | Appends data after the JPEG EOI marker |
| WAV | `.wav` | LSB | Embeds in least significant bits of PCM audio samples |
| MP3 | `.mp3` | Append | Appends data after the last valid MP3 frame |

**LSB formats** modify pixel/sample values by the smallest possible amount — the changes are imperceptible to human eyes and ears. Capacity depends on the carrier's total pixel/sample count.

**Append formats** add data after the file's logical end. The carrier plays/displays normally since media players ignore trailing data. Up to 4 GiB.

> **Important:** Sites and apps that re-compress media (most social networks and messengers) destroy hidden data. Send the file as a document or attachment instead.

> **How hidden is it?** Hidden data is invisible to people, not to software: payloads carry a recognisable marker, so anyone running HideandSeek can tell that something is there. Encryption is what keeps them from reading it.

---

## Encryption Details

Keys are derived with **Argon2id** (64 MiB, 3 passes) and a random 16-byte salt per payload. The filename is encrypted along with the contents. The rest of the header (type, size, whether it is compressed) is readable but authenticated, so tampering is detected.

Files made by version 0.1 can still be opened. Version 0.1 cannot open encrypted payloads made by 0.2 or later.

| Algorithm | Key Size | Nonce Size | Authentication |
|-----------|----------|------------|----------------|
| AES-256-GCM | 256-bit | 12 bytes | GCM (built-in) |
| ChaCha20-Poly1305 | 256-bit | 12 bytes | Poly1305 MAC |
| XChaCha20-Poly1305 | 256-bit | 24 bytes | Poly1305 MAC |

**Recommendation:** Use `xchacha20` for the best balance of security and nonce safety. Use `aes256` if you need hardware-accelerated performance (AES-NI).

---

## Development

| Folder | Contents |
|--------|----------|
| `crates/core` | The engine: formats, encryption, analysis |
| `crates/cli` | Command line tool |
| `crates/gui` | Desktop app (Tauri), with its page in `ui/` |
| `packaging` | Arch package and Linux desktop entry |

```bash
cargo test --workspace
cargo clippy --workspace --all-targets
```

To publish a release, raise `version` in `Cargo.toml` and push a matching tag such as `v0.2.0`. GitHub then drafts a release with all installers attached.

---

## License

No license has been chosen yet.
