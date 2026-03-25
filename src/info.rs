use std::path::Path;

use crate::crypto::EncryptionAlgorithm;
use crate::error::HideAndSeekError;
use crate::payload;
use crate::stego;

pub fn show_info(path: &Path) -> Result<(), HideAndSeekError> {
    let format = stego::detect_format(path)?;

    println!("File: {}", path.display());
    println!("Format: {}", format.name());
    println!("Method: {}", format.method());

    // Show capacity
    let cap = stego::capacity(path)?;
    println!("Capacity: {} bytes ({:.1} KB)", cap, cap as f64 / 1024.0);

    // Try to extract and parse header(s)
    match stego::extract(path) {
        Ok(blob) => {
            let payloads = payload::list_payloads(&blob);
            if payloads.is_empty() {
                println!("\nNo valid HideandSeek data detected.");
                return Ok(());
            }

            let total = payloads.len();
            println!(
                "\n--- Hidden data detected ({} payload{}) ---",
                total,
                if total == 1 { "" } else { "s" }
            );

            for (i, (header, _, _)) in payloads.iter().enumerate() {
                if total > 1 {
                    println!("\n  [Payload {}]", i + 1);
                }
                println!(
                    "Payload type: {}",
                    if header.is_file { "File" } else { "Text" }
                );
                if header.encrypted && header.filename.is_empty() && header.is_file {
                    println!("Original filename: [encrypted]");
                } else if !header.filename.is_empty() {
                    println!("Original filename: {}", header.filename);
                }
                println!("Payload size: {} bytes", header.payload_size);
                println!(
                    "Compressed: {}",
                    if header.compressed { "yes" } else { "no" }
                );
                if header.encrypted {
                    let algo_name = EncryptionAlgorithm::from_u8(header.encryption_algo)
                        .map(|a| a.name())
                        .unwrap_or("unknown");
                    println!("Encrypted: yes ({})", algo_name);
                } else {
                    println!("Encrypted: no");
                }
            }
        }
        Err(_) => {
            println!("\nNo hidden data detected.");
        }
    }

    Ok(())
}
