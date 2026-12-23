use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Sandbox(tempfile::TempDir);

impl Sandbox {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../core/tests/fixtures");
        for ext in ["png", "jpg"] {
            let name = format!("v1.{ext}");
            std::fs::copy(fixtures.join(&name), dir.path().join(&name)).unwrap();
        }
        let s = Self(dir);
        s.ok(&["sanitize", "-i", "v1.png", "-o", "c.png"]);
        s.ok(&["sanitize", "-i", "v1.jpg", "-o", "c.jpg"]);
        s
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_hideandseek"))
            .args(args)
            .current_dir(self.0.path())
            .env_remove("HIDEANDSEEK_PASSWORD")
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?}: {err}");
        String::from_utf8(out.stdout).unwrap()
    }

    fn fails(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(!out.status.success(), "{args:?} should fail");
        String::from_utf8_lossy(&out.stderr).into_owned()
    }
}

#[test]
fn password_alone_turns_on_encryption() {
    let s = Sandbox::new();
    s.ok(&[
        "embed", "-i", "c.png", "-o", "o.png", "-m", "hi", "-p", "pw",
    ]);
    assert!(s.ok(&["info", "-i", "o.png"]).contains("XChaCha20"));
    assert_eq!(s.ok(&["extract", "-i", "o.png", "-p", "pw"]), "hi\n");
    assert!(s
        .fails(&["extract", "-i", "o.png", "-p", "no"])
        .contains("wrong password"));
    s.fails(&["embed", "-i", "c.png", "-o", "x.png", "-m", "hi", "-p", ""]);
}

#[test]
fn hostile_filename_stays_in_current_folder() {
    let s = Sandbox::new();
    let name = b"../../escaped.txt";
    let mut blob = b"HSEK\x01\x04\x00\x00".to_vec();
    blob.push(name.len() as u8);
    blob.extend_from_slice(name);
    blob.extend_from_slice(&5u64.to_be_bytes());
    blob.extend_from_slice(b"PWNED");
    let mut jpg = std::fs::read(s.path("c.jpg")).unwrap();
    jpg.extend_from_slice(&(blob.len() as u32).to_be_bytes());
    jpg.extend_from_slice(&blob);
    std::fs::write(s.path("evil.jpg"), jpg).unwrap();

    std::fs::write(s.path("escaped.txt"), "mine").unwrap();
    s.ok(&["extract", "-i", "evil.jpg"]);
    assert_eq!(std::fs::read(s.path("escaped.txt")).unwrap(), b"mine");
    assert_eq!(std::fs::read(s.path("escaped (1).txt")).unwrap(), b"PWNED");
}

#[test]
fn payloads_with_different_passwords() {
    let s = Sandbox::new();
    s.ok(&[
        "embed", "-i", "c.jpg", "-o", "o.jpg", "-m", "one", "-p", "a",
    ]);
    s.ok(&[
        "embed", "-i", "o.jpg", "-o", "o.jpg", "-m", "two", "-p", "b",
    ]);
    s.ok(&["embed", "-i", "o.jpg", "-o", "o.jpg", "-m", "three"]);
    let get =
        |n, extra: &[&str]| s.ok(&[&["extract", "-i", "o.jpg", "--index", n], extra].concat());
    assert_eq!(get("1", &["-p", "a"]), "one\n");
    assert_eq!(get("2", &["-p", "b"]), "two\n");
    assert_eq!(get("3", &[]), "three\n");

    let out = s.run(&["extract", "-i", "o.jpg", "-p", "a", "-o", "t.txt"]);
    assert!(!out.status.success());
    assert_eq!(std::fs::read(s.path("t_1.txt")).unwrap(), b"one");
    assert_eq!(std::fs::read(s.path("t_3.txt")).unwrap(), b"three");
    assert!(!s.path("t_2.txt").exists());
}

#[test]
fn refuses_output_that_would_destroy_the_data() {
    let s = Sandbox::new();
    s.fails(&["embed", "-i", "c.png", "-o", "o.jpg", "-m", "hi"]);
    assert!(!s.path("o.jpg").exists());
}
