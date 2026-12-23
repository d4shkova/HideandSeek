mod cli;

use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::Parser;
use hideandseek_core::analyze::{self, Severity};
use hideandseek_core::fsutil::{printable, safe_filename, suffixed, unused_path, write_atomic};
use hideandseek_core::payload::{self, Protection, Recovered, Secret};
use hideandseek_core::{info, Carrier, EncryptionAlgorithm, HideAndSeekError, Zeroizing};

use cli::{Cli, Command, Verbosity};

fn main() -> Result<()> {
    let cli = Cli::parse();
    let verbosity = cli.verbosity();

    match cli.command {
        Command::Embed(args) => cmd_embed(args, verbosity),
        Command::Extract(args) => cmd_extract(args, verbosity),
        Command::Info(args) => cmd_info(args),
        Command::Sanitize(args) => cmd_sanitize(args, verbosity),
        Command::Analyze(args) => cmd_analyze(args, verbosity),
    }
}

fn open(path: &Path) -> Result<Carrier> {
    Carrier::open(path).with_context(|| format!("failed to open {}", path.display()))
}

fn save(path: &Path, data: &[u8]) -> Result<()> {
    write_atomic(path, data).with_context(|| format!("failed to write {}", path.display()))
}

fn cmd_embed(args: cli::EmbedArgs, verbosity: Verbosity) -> Result<()> {
    let carrier = open(&args.input)?;
    let format = carrier.output_format(&args.output)?;

    let (data, filename) = match (args.message, &args.file) {
        (Some(text), _) => (Zeroizing::new(text.into_bytes()), None),
        (None, Some(path)) => {
            let data = fs::read(path)
                .with_context(|| format!("failed to read payload file: {}", path.display()))?;
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            (Zeroizing::new(data), Some(name.into_owned()))
        }
        (None, None) => unreachable!("clap requires one of them"),
    };

    let password = args.password.map(Zeroizing::new);
    // A password on its own must mean "encrypt": silently storing the data in the
    // clear would be the worst possible reading.
    let algorithm = match (args.encryption, &password) {
        (Some(choice), _) => Some(EncryptionAlgorithm::from(choice)),
        (None, Some(_)) => Some(EncryptionAlgorithm::XChaCha20Poly1305),
        (None, None) => None,
    };
    let password = match (algorithm, password) {
        (Some(_), None) => Some(prompt_new_password()?),
        (_, password) => password,
    };

    if verbosity == Verbosity::Verbose {
        eprintln!("Payload size: {} bytes", data.len());
        eprintln!("Compression: {}", if args.compress { "on" } else { "off" });
        eprintln!("Encryption: {}", algorithm.map_or("none", |a| a.name()));
    }

    let secret = Secret {
        data: &data,
        filename: filename.as_deref(),
    };
    let protection = Protection {
        encryption: algorithm.zip(password.as_ref().map(|p| p.as_str())),
        compress: args.compress,
    };
    let output = carrier
        .hide(&[secret], &protection, format)
        .context("failed to embed data into carrier")?;
    save(&args.output, &output)?;

    if verbosity != Verbosity::Quiet {
        let what = match filename {
            Some(name) => format!("file '{}'", printable(&name)),
            None => "text message".into(),
        };
        println!(
            "Successfully embedded {what} into {}",
            args.output.display()
        );
    }
    Ok(())
}

fn cmd_extract(args: cli::ExtractArgs, verbosity: Verbosity) -> Result<()> {
    let blob = open(&args.input)?
        .extract()
        .context("failed to extract data from carrier")?;
    let entries = payload::list(&blob);
    let total = entries.len();

    let selected: Vec<_> = match args.index {
        Some(index) => {
            let entry = index
                .checked_sub(1)
                .and_then(|i| entries.get(i))
                .ok_or(HideAndSeekError::NoSuchPayload { index, total })?;
            vec![(index, entry)]
        }
        None => entries
            .iter()
            .enumerate()
            .map(|(i, e)| (i + 1, e))
            .collect(),
    };

    let mut password = args.password.map(Zeroizing::new);
    if password.is_none() && selected.iter().any(|(_, e)| e.is_encrypted()) {
        password = Some(prompt_password("Enter password: ")?);
    }

    let mut failed = 0;
    let numbered = selected.len() > 1;
    for (index, entry) in selected {
        // Payloads can have different passwords, so one failing must not stop the rest.
        let result = entry
            .open(password.as_ref().map(|p| p.as_str()))
            .map_err(anyhow::Error::from)
            .and_then(|item| {
                let suffix = numbered.then_some(index);
                deliver(&item, args.output.as_deref(), suffix, verbosity)
            });
        if let Err(e) = result {
            if !numbered {
                return Err(e);
            }
            eprintln!("[Payload {index}] {e:#}");
            failed += 1;
        }
    }
    if failed > 0 {
        bail!("{failed} of {total} payloads could not be extracted");
    }
    Ok(())
}

/// Print or save one recovered payload.
fn deliver(
    item: &Recovered,
    output: Option<&Path>,
    index: Option<usize>,
    verbosity: Verbosity,
) -> Result<()> {
    let stored_name = item.is_file.then(|| safe_filename(&item.filename));
    if verbosity == Verbosity::Verbose {
        let kind = if item.is_file { "file" } else { "text" };
        eprintln!(
            "[Payload {}] {kind}, {} bytes",
            index.unwrap_or(1),
            item.data.len()
        );
    }

    let path: PathBuf = match (output, &stored_name) {
        (Some(out), name) => {
            let mut path = out.to_path_buf();
            if let (None, Some(name)) = (path.extension(), name) {
                if let Some(ext) = Path::new(name).extension() {
                    path.set_extension(ext);
                }
            }
            match index {
                Some(n) => suffixed(&path, &format!("_{n}")),
                None => path,
            }
        }
        (None, Some(name)) => unused_path(Path::new(name)),
        (None, None) => return print_text(&item.data, index),
    };
    save(&path, &item.data)?;
    if verbosity != Verbosity::Quiet {
        println!("Successfully extracted to: {}", path.display());
    }
    Ok(())
}

fn print_text(data: &[u8], index: Option<usize>) -> Result<()> {
    let mut stdout = io::stdout().lock();
    if let Some(n) = index {
        write!(stdout, "[Payload {n}] ")?;
    }
    if stdout.is_terminal() {
        writeln!(stdout, "{}", printable(&String::from_utf8_lossy(data)))?;
    } else {
        stdout.write_all(data)?;
        stdout.write_all(b"\n")?;
    }
    Ok(())
}

fn cmd_info(args: cli::InfoArgs) -> Result<()> {
    let carrier = open(&args.input)?;
    let info = info::inspect(&carrier).context("failed to read carrier info")?;

    println!("File: {}", args.input.display());
    println!("Format: {}", info.format.name());
    println!("Method: {}", info.format.method());
    match info.capacity {
        Some(n) => println!(
            "Capacity: {n} bytes ({:.1} KB), {} bytes free",
            n as f64 / 1024.0,
            n.saturating_sub(info.used)
        ),
        None => println!("Capacity: no fixed limit"),
    }

    if info.payloads.is_empty() {
        println!("\nNo hidden data detected.");
        return Ok(());
    }
    let total = info.payloads.len();
    let plural = if total == 1 { "" } else { "s" };
    println!("\n--- Hidden data detected ({total} payload{plural}) ---");
    for (i, p) in info.payloads.iter().enumerate() {
        println!("\n[Payload {}]", i + 1);
        println!("  Type: {}", if p.is_file { "File" } else { "Text" });
        if p.is_file {
            println!(
                "  Filename: {}",
                p.filename.as_deref().unwrap_or("[encrypted]")
            );
        }
        println!("  Stored size: {} bytes", p.stored_size);
        println!("  Compressed: {}", if p.compressed { "yes" } else { "no" });
        println!("  Encrypted: {}", p.encryption.unwrap_or("no"));
    }
    Ok(())
}

fn cmd_sanitize(args: cli::SanitizeArgs, verbosity: Verbosity) -> Result<()> {
    let output = args.output.as_ref().unwrap_or(&args.input);
    let carrier = open(&args.input)?;
    let result = carrier
        .sanitize(carrier.output_format(output)?)
        .context("failed to sanitize file")?;
    save(output, &result.bytes)?;

    if verbosity != Verbosity::Quiet {
        println!("Sanitized: {}", output.display());
        println!("  HideandSeek payloads removed: {}", result.payloads);
        if result.trailing_bytes > 0 {
            println!("  Appended bytes removed: {}", result.trailing_bytes);
        }
    }
    Ok(())
}

fn cmd_analyze(args: cli::AnalyzeArgs, verbosity: Verbosity) -> Result<()> {
    let carrier = open(&args.input)?;
    let findings = analyze::analyze(&carrier);

    if let (Some(n), Some(output)) = (args.extract, &args.output) {
        let (_, range) = analyze::nth_extractable(&findings, n).with_context(|| {
            format!("no extractable finding #{n}; run without --extract to see what there is")
        })?;
        let data = &carrier.bytes()[range];
        save(output, data)?;
        if verbosity != Verbosity::Quiet {
            println!(
                "Extracted finding #{n} ({} bytes) to {}",
                data.len(),
                output.display()
            );
        }
        return Ok(());
    }

    println!("=== Steganographic Analysis Report ===");
    println!("File: {}", args.input.display());
    println!("Format: {}", carrier.format().name());
    println!("Size: {} bytes\n", carrier.bytes().len());

    let mut extractable = 0;
    for f in &findings {
        let mark = match f.severity {
            Severity::High => "[!]",
            Severity::Suspicious => "[?]",
            Severity::Info => "[i]",
        };
        print!("{mark} {}", f.description);
        if f.extractable.is_some() {
            extractable += 1;
            print!("  [extract: {extractable}]");
        }
        println!();
        if let Some(hint) = &f.hint {
            println!("    -> {hint}");
        }
    }

    let count = |s| findings.iter().filter(|f| f.severity == s).count();
    let (high, suspicious) = (count(Severity::High), count(Severity::Suspicious));
    if high + suspicious == 0 {
        println!("No steganographic indicators found.");
    } else {
        println!("\nSummary: {high} high, {suspicious} suspicious, {extractable} extractable");
    }
    if extractable > 0 {
        println!(
            "To extract: hideandseek analyze -i {} --extract <N> -o <output>",
            args.input.display()
        );
    }
    Ok(())
}

fn prompt_password(prompt: &str) -> Result<Zeroizing<String>> {
    let password =
        Zeroizing::new(rpassword::prompt_password(prompt).context("failed to read password")?);
    if password.is_empty() {
        return Err(HideAndSeekError::PasswordRequired.into());
    }
    Ok(password)
}

/// Ask twice: a typo here would make the hidden data unrecoverable.
fn prompt_new_password() -> Result<Zeroizing<String>> {
    let password = prompt_password("Enter password: ")?;
    if *password != *prompt_password("Repeat password: ")? {
        bail!("the passwords do not match");
    }
    Ok(password)
}
