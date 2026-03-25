# HideandSeek

A powerful CLI steganography tool for embedding and extracting hidden data in images and audio files. Supports multiple carrier formats, strong encryption, compression, and multi-payload embedding.

## Features

- **5 Carrier Formats** — PNG, BMP, JPG/JPEG, WAV, MP3
- **3 Encryption Algorithms** — AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305
- **Compression** — Zlib (DEFLATE) compression to minimize payload size
- **Multi-Payload** — Embed multiple payloads into a single carrier file
- **File & Text** — Hide text messages or entire files
- **Sanitize** — Strip all hidden data from a carrier file
- **Cross-Platform** — Runs on Linux and Windows

---

## Table of Contents

- [Installation](#installation)
  - [Prerequisites](#prerequisites)
  - [Linux (CachyOS / Arch-based)](#linux-cachyos--arch-based)
  - [Linux (Debian / Ubuntu)](#linux-debian--ubuntu)
  - [Windows](#windows)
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
- [Building from Source (Release)](#building-from-source-release)
- [License](#license)

---

## Installation

### Prerequisites

HideandSeek is written in Rust. You need the Rust toolchain installed to build from source.

**Install Rust (all platforms):**

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

Follow the on-screen prompts, then restart your terminal or run:

```bash
source "$HOME/.cargo/env"
```

Verify the installation:

```bash
rustc --version
cargo --version
```

### Linux (CachyOS / Arch-based)

CachyOS is Arch-based, so you can use `pacman` for system dependencies.

```bash
# Install build essentials
sudo pacman -S base-devel git rust

# Clone the repository
git clone https://github.com/d4shkova/hideandseek.git
cd hideandseek

# Build in release mode
cargo build --release

# The binary is at ./target/release/hideandseek
# Copy it to a directory in your PATH
sudo cp target/release/hideandseek /usr/local/bin/
```

**Optional:** If you prefer installing Rust via `rustup` instead of the `pacman` package:

```bash
sudo pacman -S base-devel git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"

git clone https://github.com/d4shkova/hideandseek.git
cd hideandseek
cargo build --release
sudo cp target/release/hideandseek /usr/local/bin/
```

### Linux (Debian / Ubuntu)

```bash
# Install build essentials
sudo apt update
sudo apt install build-essential git curl

# Install Rust via rustup
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"

# Clone and build
git clone https://github.com/d4shkova/hideandseek.git
cd hideandseek
cargo build --release
sudo cp target/release/hideandseek /usr/local/bin/
```

### Windows

#### Option 1: Using `cargo install` (recommended)

1. **Install Rust:** Download and run the installer from [https://rustup.rs](https://rustup.rs). Choose the default installation.

2. **Install Visual Studio Build Tools:** When prompted by the Rust installer, install the required MSVC build tools. Or download them manually from [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) — select "Desktop development with C++".

3. **Open a new terminal** (Command Prompt or PowerShell) and verify:

   ```powershell
   rustc --version
   cargo --version
   ```

4. **Clone and build:**

   ```powershell
   git clone https://github.com/d4shkova/hideandseek.git
   cd hideandseek
   cargo build --release
   ```

5. **Add to PATH:** Copy the binary or add the build directory to your system PATH:

   ```powershell
   # Copy to a directory already in PATH, or:
   copy target\release\hideandseek.exe C:\Users\%USERNAME%\.cargo\bin\
   ```

#### Option 2: Using WSL (Windows Subsystem for Linux)

If you prefer a Linux-like environment on Windows, install WSL and follow the Linux instructions above:

```powershell
wsl --install
```

Then open the WSL terminal and follow the [Linux (Debian / Ubuntu)](#linux-debian--ubuntu) instructions.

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
| `-e, --encryption <ALG>` | Encryption: `aes256`, `chacha20`, `xchacha20` |
| `-p, --password <PASS>` | Password for encryption (will prompt if omitted) |
| `--compress` | Compress the payload before embedding |

> **Note:** You must specify either `--message` or `--file`, but not both.

### Extract

Extract hidden data from a carrier file.

```
hideandseek extract -i <FILE> [-o <OUTPUT>] [-e <ENCRYPTION>] [-p <PASSWORD>] [--index <N>]
```

| Flag | Description |
|------|-------------|
| `-i, --input <FILE>` | Input file with hidden data (required) |
| `-o, --output <FILE>` | Output path (text payloads print to stdout if omitted) |
| `-e, --encryption <ALG>` | Encryption algorithm used during embedding |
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

Detects signatures from: HideandSeek, OpenStego, DeepSound, SilentEye, steghide, and other common steganography tools. Also checks for appended data, suspicious LSB patterns, and metadata anomalies.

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
hideandseek extract -i secure.png -e aes256 -p "mypassword"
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
hideandseek extract -i stacked.png --index 2 -o recovered2.txt -e aes256 -p "pass"
```

### Inspecting a File

```bash
hideandseek info -i suspicious_image.png
```

Example output:

```
File: suspicious_image.png
Format: PNG
Capacity: 786,432 bytes

--- Hidden data detected (2 payloads) ---

Payload 1:
  Type: File (secret.jpg)
  Size: 45,231 bytes
  Encrypted: No
  Compressed: No

Payload 2:
  Type: Text
  Size: 128 bytes
  Encrypted: AES-256-GCM
  Compressed: Yes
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
Analyzing: suspicious_image.png

[HIGH] DeepSound 2.0 payload detected — quality: normal, encrypted: true (password-protected, AES-256-ECB with SHA-1 key hash)
  → Use DeepSound application to extract, or deepsound2john + John the Ripper for password recovery

[MEDIUM] Appended data detected after PNG IEND marker (2,048 bytes)
  → Extractable (use --extract N)

[LOW] LSB plane shows non-random patterns in red channel
```

Extract a detected finding:

```bash
hideandseek analyze -i suspicious_image.png --extract 2 -o appended_data.bin
```

---

## Supported Formats

| Format | Extension | Method | Notes |
|--------|-----------|--------|-------|
| PNG | `.png` | LSB | Embeds in least significant bits of pixel channels (RGB/RGBA) |
| BMP | `.bmp` | LSB | Embeds in least significant bits of pixel channels |
| JPEG | `.jpg`, `.jpeg` | Append | Appends data after the JPEG EOI marker |
| WAV | `.wav` | LSB | Embeds in least significant bits of PCM audio samples |
| MP3 | `.mp3` | Append | Appends data after the last valid MP3 frame |

**LSB formats** modify pixel/sample values by the smallest possible amount — the changes are imperceptible to human eyes and ears. Capacity depends on the carrier's total pixel/sample count.

**Append formats** add data after the file's logical end. The carrier plays/displays normally since media players ignore trailing data. No capacity limit beyond filesystem constraints.

---

## Encryption Details

All encryption uses **Argon2id** for key derivation (memory-hard, resistant to GPU/ASIC attacks) with a random 16-byte salt per payload.

| Algorithm | Key Size | Nonce Size | Authentication |
|-----------|----------|------------|----------------|
| AES-256-GCM | 256-bit | 12 bytes | GCM (built-in) |
| ChaCha20-Poly1305 | 256-bit | 12 bytes | Poly1305 MAC |
| XChaCha20-Poly1305 | 256-bit | 24 bytes | Poly1305 MAC |

**Recommendation:** Use `xchacha20` for the best balance of security and nonce safety. Use `aes256` if you need hardware-accelerated performance (AES-NI).

---

## Building from Source (Release)

For an optimized binary with maximum performance:

```bash
cargo build --release
```

The release profile is configured with:
- **opt-level 3** — maximum compiler optimizations
- **LTO** — link-time optimization for smaller, faster binaries
- **strip** — symbols stripped for smaller binary size

The output binary is located at `target/release/hideandseek` (or `target\release\hideandseek.exe` on Windows).

---

## License

See [LICENSE](LICENSE) for details.
