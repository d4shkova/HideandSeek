//! Safe handling of output files and untrusted filenames.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const FALLBACK_NAME: &str = "extracted_payload";
const MAX_NAME_BYTES: usize = 200;

/// Write a file so that a crash or full disk never leaves it half written:
/// the data goes to a temporary file next to it, which then replaces it.
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let existing = fs::metadata(path).ok();
    if let Some(meta) = &existing {
        if !meta.is_file() {
            // e.g. /dev/stdout or a named pipe: these cannot be replaced.
            return fs::write(path, data);
        }
    }
    // Follow symlinks so the link's target is updated, not the link itself.
    let target = if existing.is_some() {
        fs::canonicalize(path)?
    } else {
        path.to_path_buf()
    };
    let dir = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    let mut builder = tempfile::Builder::new();
    builder.prefix(".hideandseek-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o666)); // umask still applies
    }
    let mut tmp = builder.tempfile_in(dir)?;
    tmp.write_all(data)?;
    if let Some(meta) = existing {
        if meta.permissions().readonly() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the output file is read-only",
            ));
        }
        tmp.as_file().set_permissions(meta.permissions())?;
    }
    tmp.as_file().sync_all()?;
    tmp.persist(&target).map_err(|e| e.error)?;
    Ok(())
}

/// Reduce a filename found inside a carrier to a harmless bare name. Without
/// this a crafted file could write to `../../.bashrc` or an absolute path.
pub fn safe_filename(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|&c| !is_deceptive(c))
        .map(|c| if r#"<>:"|?*"#.contains(c) { '_' } else { c })
        .collect();
    // Leading dots make hidden files; Windows drops trailing dots and spaces.
    let trimmed = cleaned
        .trim_start_matches(['.', ' '])
        .trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        return FALLBACK_NAME.into();
    }

    let (stem, ext) = match trimmed.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && e.len() <= 16 => (s, format!(".{e}")),
        _ => (trimmed, String::new()),
    };
    let mut end = stem.len().min(MAX_NAME_BYTES);
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    let first = trimmed.split('.').next().unwrap_or("").trim_end();
    let prefix = if is_windows_device(first) { "_" } else { "" };
    format!("{prefix}{}{ext}", &stem[..end])
}

/// Control characters, and the invisible Unicode direction marks that can make
/// `evil<RLO>gpj.exe` display as if it ended in `.jpg`.
fn is_deceptive(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

fn is_windows_device(stem: &str) -> bool {
    let s = stem.to_ascii_uppercase();
    matches!(s.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (s.len() == 4
            && (s.starts_with("COM") || s.starts_with("LPT"))
            && s.as_bytes()[3].is_ascii_digit())
}

/// Make untrusted text safe to print to a terminal: escape sequences could
/// otherwise rewrite the screen or change the terminal's settings.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            c if is_deceptive(c) => '\u{FFFD}',
            c => c,
        })
        .collect()
}

/// `path` if nothing is there, else the same name with ` (1)`, ` (2)`, ... added.
pub fn unused_path(path: &Path) -> PathBuf {
    if fs::symlink_metadata(path).is_err() {
        return path.to_path_buf();
    }
    (1..)
        .map(|n| suffixed(path, &format!(" ({n})")))
        .find(|p| fs::symlink_metadata(p).is_err())
        .expect("an unused number exists")
}

/// Insert `suffix` between a file's stem and extension.
pub fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_stem().unwrap_or_default().to_os_string();
    name.push(suffix);
    if let Some(ext) = path.extension() {
        name.push(".");
        name.push(ext);
    }
    path.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filenames_cannot_escape() {
        for (input, expected) in [
            ("report.pdf", "report.pdf"),
            ("../../etc/passwd", "passwd"),
            ("/etc/shadow", "shadow"),
            (r"C:\Windows\System32\evil.dll", "evil.dll"),
            ("..", FALLBACK_NAME),
            ("", FALLBACK_NAME),
            ("dir/", FALLBACK_NAME),
            (".bashrc", "bashrc"),
            ("a\u{1b}[31m.txt", "a[31m.txt"),
            ("evil\u{202E}gpj.exe", "evilgpj.exe"),
            ("CON.txt", "_CON.txt"),
            ("file.txt:stream", "file.txt_stream"),
            ("trailing. . ", "trailing"),
            ("naïve 文件.txt", "naïve 文件.txt"),
        ] {
            assert_eq!(safe_filename(input), expected, "for {input:?}");
        }
        assert!(safe_filename(&"é".repeat(500)).len() <= MAX_NAME_BYTES + 17);
    }

    #[test]
    fn atomic_write_replaces_and_unused_path_avoids() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.txt");
        write_atomic(&path, b"one").unwrap();
        write_atomic(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        assert_eq!(unused_path(&path), dir.path().join("a (1).txt"));
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_keeps_symlink_and_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (real, link) = (dir.path().join("real"), dir.path().join("link"));
        fs::write(&real, b"old").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        write_atomic(&link, b"new").unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(fs::read(&real).unwrap(), b"new");
        assert_eq!(
            fs::metadata(&real).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
