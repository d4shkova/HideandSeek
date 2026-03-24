use std::path::Path;

use crate::error::HideAndSeekError;
use crate::header::Header;
use crate::crypto::EncryptionAlgorithm;
use crate::stego;

pub fn show_info(path: &Path) -> Result<(), HideAndSeekError> {
    let format = stego::detect_format(path)?;

    println!("File: {}", path.display());
    println!("Format: {}", format.name());
    println!("Method: {}", format.method());

    // Show capacity
    let cap = stego::capacity(path)?;
    println!("Capacity: {} bytes ({:.1} KB)", cap, cap as f64 / 1024.0);

    // Try to extract and parse header
    match stego::extract(path) {
        Ok(blob) => {
            match Header::from_bytes(&blob) {
                Ok((header, _)) => {
                    println!("\n--- Hidden data detected ---");
                    println!(
                        "Payload type: {}",
                        if header.is_file { "File" } else { "Text" }
                    );
                    if !header.filename.is_empty() {
                        println!("Original filename: {}", header.filename);
                    }
                    println!("Payload size: {} bytes", header.payload_size);
                    println!("Compressed: {}", if header.compressed { "yes" } else { "no" });
                    if header.encrypted {
                        let algo_name = EncryptionAlgorithm::from_u8(header.encryption_algo)
                            .map(|a| a.name())
                            .unwrap_or("unknown");
                        println!("Encrypted: yes ({})", algo_name);
                    } else {
                        println!("Encrypted: no");
                    }
                }
                Err(_) => {
                    println!("\nNo valid HideandSeek data detected.");
                }
            }
        }
        Err(_) => {
            println!("\nNo hidden data detected.");
        }
    }

    Ok(())
}
