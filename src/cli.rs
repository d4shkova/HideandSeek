use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "hideandseek",
    about = "A steganography tool for embedding and extracting hidden data in images and audio files",
    version,
    after_help = "\
Common flags (per subcommand):
  -i, --input <FILE>         Input carrier file (embed/extract/info)
  -o, --output <FILE>        Output file path (embed/extract)
  -m, --message <TEXT>        Text message to embed (embed only)
  -f, --file <FILE>           File to embed (embed only)
  -e, --encryption <ALG>     Encryption: aes256, chacha20, xchacha20
  -p, --password <PASS>      Password for encryption/decryption
      --compress              Compress payload before embedding

Run `hideandseek <command> --help` for full details on each subcommand."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,

    /// Increase output verbosity
    #[arg(short, long, global = true)]
    pub verbose: bool,

    /// Suppress all non-essential output
    #[arg(short, long, global = true)]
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
pub struct EmbedArgs {
    /// Input carrier file (PNG, BMP, JPG, WAV, or MP3)
    #[arg(short, long)]
    pub input: PathBuf,

    /// Text message to embed
    #[arg(short, long, conflicts_with = "file")]
    pub message: Option<String>,

    /// File to embed
    #[arg(short, long, conflicts_with = "message")]
    pub file: Option<PathBuf>,

    /// Output file path
    #[arg(short, long)]
    pub output: PathBuf,

    /// Encryption algorithm
    #[arg(short, long, value_enum)]
    pub encryption: Option<EncryptionChoice>,

    /// Password for encryption (will prompt if encryption is set but password is omitted)
    #[arg(short, long)]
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

    /// Encryption algorithm used during embedding
    #[arg(short, long, value_enum)]
    pub encryption: Option<EncryptionChoice>,

    /// Password for decryption (will prompt if encryption is set but password is omitted)
    #[arg(short, long)]
    pub password: Option<String>,

    /// Output file path (optional for text payloads; displayed to stdout if omitted)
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
    #[arg(long)]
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
