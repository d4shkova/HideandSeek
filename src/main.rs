mod cli;
mod compress;
mod crypto;
mod error;
mod header;
mod info;
mod payload;
mod stego;

use std::fs;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};
use clap::Parser;

use cli::{Cli, Command, Verbosity};
use crypto::EncryptionAlgorithm;
use error::HideAndSeekError;

fn main() -> Result<()> {
    let cli = Cli::parse();
    let verbosity = cli.verbosity();

    match cli.command {
        Command::Embed(args) => cmd_embed(args, verbosity),
        Command::Extract(args) => cmd_extract(args, verbosity),
        Command::Info(args) => cmd_info(args),
    }
}

fn cmd_embed(args: cli::EmbedArgs, verbosity: Verbosity) -> Result<()> {
    // Determine payload
    let (data, is_file, filename) = if let Some(ref msg) = args.message {
        (msg.as_bytes().to_vec(), false, String::new())
    } else if let Some(ref file_path) = args.file {
        let data = fs::read(file_path)
            .with_context(|| format!("failed to read payload file: {}", file_path.display()))?;
        let fname = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        (data, true, fname)
    } else {
        return Err(HideAndSeekError::NoPayload.into());
    };

    // Handle encryption
    let encryption = args.encryption.map(EncryptionAlgorithm::from);
    let password = get_password(args.password.as_deref(), encryption.is_some())?;

    if verbosity == Verbosity::Verbose {
        eprintln!("Payload size: {} bytes", data.len());
        if args.compress {
            eprintln!("Compression: enabled");
        }
        if let Some(algo) = encryption {
            eprintln!("Encryption: {}", algo.name());
        }
    }

    // Check capacity for LSB-based formats
    let format = stego::detect_format(&args.input)?;
    if matches!(
        format,
        stego::CarrierFormat::Png | stego::CarrierFormat::Bmp | stego::CarrierFormat::Wav
    ) {
        let cap = stego::capacity(&args.input)?;
        // Rough estimate of blob size (header ~30-60 bytes + payload + encryption overhead)
        let estimated_size = data.len() + 100;
        if estimated_size > cap {
            return Err(HideAndSeekError::CapacityExceeded {
                required: estimated_size,
                available: cap,
            }
            .into());
        }
    }

    // Prepare the payload blob (compress, encrypt, add header)
    let blob = payload::prepare_payload(
        &data,
        is_file,
        &filename,
        encryption,
        password.as_deref(),
        args.compress,
    )?;

    if verbosity == Verbosity::Verbose {
        eprintln!("Blob size (after processing): {} bytes", blob.len());
    }

    // Embed into carrier
    stego::embed(&args.input, &args.output, &blob)
        .with_context(|| "failed to embed data into carrier")?;

    if verbosity != Verbosity::Quiet {
        println!(
            "Successfully embedded {} into {}",
            if is_file {
                format!("file '{}'", filename)
            } else {
                "text message".to_string()
            },
            args.output.display()
        );
    }

    Ok(())
}

fn cmd_extract(args: cli::ExtractArgs, verbosity: Verbosity) -> Result<()> {
    // Extract raw blob from carrier
    let blob =
        stego::extract(&args.input).with_context(|| "failed to extract data from carrier")?;

    if verbosity == Verbosity::Verbose {
        eprintln!("Extracted blob: {} bytes", blob.len());
    }

    // Peek at the header to check if the payload is encrypted
    let (peek_header, _) = header::Header::from_bytes(&blob)
        .with_context(|| "failed to parse payload header")?;

    // Use password if provided, or prompt if the header says data is encrypted
    let password = if let Some(pw) = args.password {
        Some(pw)
    } else if peek_header.encrypted {
        let pw = rpassword::prompt_password("Enter password: ")
            .with_context(|| "failed to read password")?;
        if pw.is_empty() {
            return Err(HideAndSeekError::PasswordRequired.into());
        }
        Some(pw)
    } else {
        None
    };

    // Recover the original payload
    let (header, data) = payload::recover_payload(&blob, password.as_deref())
        .with_context(|| "failed to recover payload (wrong password or corrupted data?)")?;

    if verbosity == Verbosity::Verbose {
        eprintln!("Payload type: {}", if header.is_file { "file" } else { "text" });
        if !header.filename.is_empty() {
            eprintln!("Original filename: {}", header.filename);
        }
        eprintln!("Recovered size: {} bytes", data.len());
    }

    // Output the data
    if header.is_file {
        let output_path = if let Some(ref out) = args.output {
            out.clone()
        } else if !header.filename.is_empty() {
            Path::new(&header.filename).to_path_buf()
        } else {
            return Err(anyhow::anyhow!(
                "Payload is a file but no output path specified. Use -o <path>."
            ));
        };

        fs::write(&output_path, &data)
            .with_context(|| format!("failed to write output file: {}", output_path.display()))?;

        if verbosity != Verbosity::Quiet {
            println!(
                "Successfully extracted file to: {}",
                output_path.display()
            );
        }
    } else {
        // Text payload — display to stdout
        if let Some(ref out) = args.output {
            fs::write(out, &data)
                .with_context(|| format!("failed to write output: {}", out.display()))?;
            if verbosity != Verbosity::Quiet {
                println!("Successfully extracted text to: {}", out.display());
            }
        } else {
            // Print text directly to stdout
            std::io::stdout().write_all(&data)?;
            std::io::stdout().write_all(b"\n")?;
        }
    }

    Ok(())
}

fn cmd_info(args: cli::InfoArgs) -> Result<()> {
    info::show_info(&args.input).with_context(|| "failed to read carrier info")?;
    Ok(())
}

/// Get or prompt for a password when encryption is requested.
fn get_password(
    provided: Option<&str>,
    encryption_requested: bool,
) -> Result<Option<String>> {
    if !encryption_requested {
        return Ok(None);
    }

    if let Some(pw) = provided {
        return Ok(Some(pw.to_string()));
    }

    // Prompt for password
    let password = rpassword::prompt_password("Enter password: ")
        .with_context(|| "failed to read password")?;

    if password.is_empty() {
        return Err(HideAndSeekError::PasswordRequired.into());
    }

    Ok(Some(password))
}
