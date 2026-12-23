use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use hideandseek_core::EncryptionAlgorithm;

#[derive(Parser)]
#[command(
    name = "hideandseek",
    about = "A steganography tool for embedding and extracting hidden data in images and audio files",
    version,
    after_help = "\
Encryption passwords can also be supplied in the HIDEANDSEEK_PASSWORD environment
variable, which unlike --password is not visible to other users of the machine.

Run `hideandseek <command> --help` for full details on each command."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,

    /// Increase output verbosity
    #[arg(short, long, global = true)]
    pub verbose: bool,

    /// Suppress all non-essential output
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    pub quiet: bool,
}

#[derive(Subcommand)]
pub enum Command {
    /// Embed a message or file into a carrier file
    Embed(EmbedArgs),
    /// Extract hidden data from a carrier file
    Extract(ExtractArgs),
    /// Show information about a carrier file (capacity, hidden data presence)
    Info(InfoArgs),
    /// Remove any hidden data from a file, restoring it to a clean state
    Sanitize(SanitizeArgs),
    /// Analyze a file for signs of steganography from any tool (forensic scanner)
    Analyze(AnalyzeArgs),
}

#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("payload").required(true).args(["message", "file"])))]
pub struct EmbedArgs {
    /// Input carrier file (PNG, BMP, JPG, WAV, or MP3)
    #[arg(short, long)]
    pub input: PathBuf,

    /// Text message to embed
    #[arg(short, long)]
    pub message: Option<String>,

    /// File to embed
    #[arg(short, long)]
    pub file: Option<PathBuf>,

    /// Output file path (PNG and BMP can be converted to each other; otherwise
    /// it must be the same format as the input)
    #[arg(short, long)]
    pub output: PathBuf,

    /// Encryption algorithm (xchacha20 if only a password is given)
    #[arg(short, long, value_enum)]
    pub encryption: Option<EncryptionChoice>,

    /// Password; giving one turns encryption on. Prompted for if omitted with -e
    #[arg(short, long, env = "HIDEANDSEEK_PASSWORD", hide_env_values = true)]
    pub password: Option<String>,

    /// Compress payload before embedding
    #[arg(long)]
    pub compress: bool,
}

#[derive(clap::Args)]
pub struct ExtractArgs {
    /// Input file containing hidden data
    #[arg(short, long)]
    pub input: PathBuf,

    /// Accepted for compatibility; the algorithm is detected automatically
    #[arg(short, long, value_enum, hide = true)]
    pub encryption: Option<EncryptionChoice>,

    /// Password for decryption (prompted for if needed and omitted)
    #[arg(short, long, env = "HIDEANDSEEK_PASSWORD", hide_env_values = true)]
    pub password: Option<String>,

    /// Output file path (default: print text, and save files under their original
    /// name in the current folder without overwriting anything)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Extract payload at this index when multiple payloads exist (1-based, default: all)
    #[arg(long)]
    pub index: Option<usize>,
}

#[derive(clap::Args)]
pub struct InfoArgs {
    /// File to inspect
    #[arg(short, long)]
    pub input: PathBuf,
}

#[derive(clap::Args)]
pub struct SanitizeArgs {
    /// Input file to sanitize
    #[arg(short, long)]
    pub input: PathBuf,

    /// Output file path (defaults to overwriting the input file)
    #[arg(short, long)]
    pub output: Option<PathBuf>,
}

#[derive(clap::Args)]
pub struct AnalyzeArgs {
    /// File to analyze for hidden steganographic content
    #[arg(short, long)]
    pub input: PathBuf,

    /// Extract a specific finding by its index (from the analysis report)
    #[arg(long, requires = "output")]
    pub extract: Option<usize>,

    /// Output file path for extracted data
    #[arg(short, long)]
    pub output: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum EncryptionChoice {
    /// AES-256-GCM
    Aes256,
    /// ChaCha20-Poly1305
    Chacha20,
    /// XChaCha20-Poly1305
    Xchacha20,
}

impl From<EncryptionChoice> for EncryptionAlgorithm {
    fn from(choice: EncryptionChoice) -> Self {
        match choice {
            EncryptionChoice::Aes256 => Self::Aes256Gcm,
            EncryptionChoice::Chacha20 => Self::ChaCha20Poly1305,
            EncryptionChoice::Xchacha20 => Self::XChaCha20Poly1305,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Verbosity {
    Verbose,
    Normal,
    Quiet,
}

impl Cli {
    pub fn verbosity(&self) -> Verbosity {
        if self.verbose {
            Verbosity::Verbose
        } else if self.quiet {
            Verbosity::Quiet
        } else {
            Verbosity::Normal
        }
    }
}
