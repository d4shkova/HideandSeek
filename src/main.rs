mod analyze;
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
        Command::Sanitize(args) => cmd_sanitize(args, verbosity),
        Command::Analyze(args) => cmd_analyze(args, verbosity),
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

    // Prepare the new payload entry (compress, encrypt, add header)
    let new_entry = payload::prepare_payload(
        &data,
        is_file,
        &filename,
        encryption,
        password.as_deref(),
        args.compress,
    )?;

    // Check if the carrier already has hidden data; if so, append to it
    let blob = if let Ok(existing_blob) = stego::extract(&args.input) {
        // Verify existing blob has valid payloads
        if !payload::list_payloads(&existing_blob).is_empty() {
            let mut combined = existing_blob;
            combined.extend_from_slice(&new_entry);
            if verbosity == Verbosity::Verbose {
                eprintln!("Appending to existing payload(s) in carrier");
            }
            combined
        } else {
            new_entry
        }
    } else {
        new_entry
    };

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

    // Check if any payload in the blob is encrypted and we need a password
    let payloads_info = payload::list_payloads(&blob);
    let any_encrypted = payloads_info.iter().any(|(h, _, _)| h.encrypted);

    let password = if let Some(pw) = args.password {
        Some(pw)
    } else if any_encrypted {
        let pw = rpassword::prompt_password("Enter password: ")
            .with_context(|| "failed to read password")?;
        if pw.is_empty() {
            return Err(HideAndSeekError::PasswordRequired.into());
        }
        Some(pw)
    } else {
        None
    };

    // Recover all payloads
    let all_payloads = payload::recover_all_payloads(&blob, password.as_deref())
        .with_context(|| "failed to recover payload (wrong password or corrupted data?)")?;

    let total = all_payloads.len();

    // If --index is specified, extract just that one
    let to_extract: Vec<(usize, &header::Header, &[u8])> = if let Some(idx) = args.index {
        if idx == 0 || idx > total {
            return Err(anyhow::anyhow!(
                "Invalid index {}. This file contains {} payload(s). Use --index 1..{}",
                idx,
                total,
                total
            ));
        }
        let (ref h, ref d) = all_payloads[idx - 1];
        vec![(idx, h, d)]
    } else {
        all_payloads
            .iter()
            .enumerate()
            .map(|(i, (h, d))| (i + 1, h, d.as_slice()))
            .collect()
    };

    for (idx, header, data) in &to_extract {
        if verbosity == Verbosity::Verbose {
            eprintln!(
                "[Payload {}] type: {}, size: {} bytes",
                idx,
                if header.is_file { "file" } else { "text" },
                data.len()
            );
            if !header.filename.is_empty() {
                eprintln!("[Payload {}] filename: {}", idx, header.filename);
            }
        }

        if header.is_file {
            let output_path = if let Some(ref out) = args.output {
                // If user-provided output has no extension, infer it from the
                // embedded filename so the extracted file gets the correct type.
                let user_ext = out
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("");
                let resolved = if user_ext.is_empty() && !header.filename.is_empty() {
                    let embedded_ext = Path::new(&header.filename)
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("");
                    if embedded_ext.is_empty() {
                        out.clone()
                    } else {
                        out.with_extension(embedded_ext)
                    }
                } else {
                    out.clone()
                };

                if total > 1 && args.index.is_none() {
                    // Multiple payloads, no specific index: add index suffix
                    let stem = resolved
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("output");
                    let ext = resolved
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("");
                    let parent = resolved.parent().unwrap_or(Path::new("."));
                    if ext.is_empty() {
                        parent.join(format!("{}_{}", stem, idx))
                    } else {
                        parent.join(format!("{}_{}.{}", stem, idx, ext))
                    }
                } else {
                    resolved
                }
            } else if !header.filename.is_empty() {
                Path::new(&header.filename).to_path_buf()
            } else {
                return Err(anyhow::anyhow!(
                    "Payload {} is a file but no output path specified. Use -o <path>.",
                    idx
                ));
            };

            fs::write(&output_path, data)
                .with_context(|| format!("failed to write output file: {}", output_path.display()))?;

            if verbosity != Verbosity::Quiet {
                println!(
                    "Successfully extracted file to: {}",
                    output_path.display()
                );
            }
        } else {
            // Text payload
            if let Some(ref out) = args.output {
                fs::write(out, data)
                    .with_context(|| format!("failed to write output: {}", out.display()))?;
                if verbosity != Verbosity::Quiet {
                    println!("Successfully extracted text to: {}", out.display());
                }
            } else {
                if total > 1 {
                    print!("[Payload {}] ", idx);
                }
                std::io::stdout().write_all(data)?;
                std::io::stdout().write_all(b"\n")?;
            }
        }
    }

    Ok(())
}

fn cmd_info(args: cli::InfoArgs) -> Result<()> {
    info::show_info(&args.input).with_context(|| "failed to read carrier info")?;
    Ok(())
}

fn cmd_sanitize(args: cli::SanitizeArgs, verbosity: Verbosity) -> Result<()> {
    let output = args.output.as_ref().unwrap_or(&args.input);

    let removed = stego::sanitize(&args.input, output)
        .with_context(|| "failed to sanitize file")?;

    if verbosity != Verbosity::Quiet {
        if removed {
            println!("Sanitized: hidden data removed from {}", output.display());
        } else {
            println!("No hidden data detected in {}", args.input.display());
        }
    }

    Ok(())
}

fn cmd_analyze(args: cli::AnalyzeArgs, verbosity: Verbosity) -> Result<()> {
    let findings = analyze::analyze(&args.input)
        .with_context(|| format!("failed to analyze {}", args.input.display()))?;

    if let Some(extract_idx) = args.extract {
        // Extraction mode
        let finding_idx = analyze::get_extractable_finding(&findings, extract_idx)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "No extractable finding #{}. Run without --extract to see available findings.",
                    extract_idx
                )
            })?;

        let data = findings[finding_idx]
            .extractable
            .as_ref()
            .expect("finding was marked extractable");

        let output = args.output.ok_or_else(|| {
            anyhow::anyhow!("--output (-o) is required when using --extract")
        })?;

        fs::write(&output, data)
            .with_context(|| format!("failed to write extracted data to {}", output.display()))?;

        if verbosity != Verbosity::Quiet {
            println!(
                "Extracted finding #{} ({} bytes) to {}",
                extract_idx,
                data.len(),
                output.display()
            );
            if let Some(ref hint) = findings[finding_idx].extract_hint {
                println!("Note: {}", hint);
            }
        }
    } else {
        // Analysis/report mode
        analyze::print_report(&args.input, &findings);
    }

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
