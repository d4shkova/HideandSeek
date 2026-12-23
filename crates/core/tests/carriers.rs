//! End-to-end checks on real media files. The `v1.*` fixtures were written by
//! version 0.1 and hold a text message plus a compressed, encrypted file.

use std::path::{Path, PathBuf};

use hideandseek_core::analyze::{analyze, Severity};
use hideandseek_core::payload::{self, Protection, Secret};
use hideandseek_core::{info, Carrier, CarrierFormat, EncryptionAlgorithm, HideAndSeekError};

const FORMATS: [&str; 5] = ["png", "bmp", "jpg", "wav", "mp3"];

fn fixture(ext: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/v1.{ext}"))
}

fn load(bytes: &[u8], ext: &str) -> Carrier {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("file.{ext}"));
    std::fs::write(&path, bytes).unwrap();
    Carrier::open(&path).unwrap()
}

fn clean(ext: &str) -> Carrier {
    let c = Carrier::open(&fixture(ext)).unwrap();
    load(&c.sanitize(c.format()).unwrap().bytes, ext)
}

fn text(data: &[u8]) -> Secret<'_> {
    Secret {
        data,
        filename: None,
    }
}

#[test]
fn files_from_version_0_1_still_open() {
    for ext in FORMATS {
        let blob = Carrier::open(&fixture(ext)).unwrap().extract().unwrap();
        let entries = payload::list(&blob);
        assert_eq!(entries.len(), 2, "{ext}");
        assert_eq!(*entries[0].open(None).unwrap().data, b"legacy text");
        let file = entries[1].open(Some("pw")).unwrap();
        assert_eq!(file.filename, "secret.txt");
        assert_eq!(*file.data, b"file body\n");
    }
}

#[test]
fn appending_keeps_earlier_payloads() {
    for ext in FORMATS {
        let old = Carrier::open(&fixture(ext)).unwrap();
        let protection = Protection {
            encryption: Some((EncryptionAlgorithm::XChaCha20Poly1305, "new")),
            compress: true,
        };
        let bytes = old
            .hide(&[text(b"third")], &protection, old.format())
            .unwrap();
        let blob = load(&bytes, ext).extract().unwrap();
        let entries = payload::list(&blob);
        assert_eq!(entries.len(), 3, "{ext}");
        assert_eq!(*entries[0].open(None).unwrap().data, b"legacy text");
        assert_eq!(*entries[1].open(Some("pw")).unwrap().data, b"file body\n");
        assert_eq!(*entries[2].open(Some("new")).unwrap().data, b"third");
    }
}

#[test]
fn sanitize_removes_everything() {
    for ext in FORMATS {
        let old = Carrier::open(&fixture(ext)).unwrap();
        let result = old.sanitize(old.format()).unwrap();
        assert_eq!(result.payloads, 2, "{ext}");
        let c = load(&result.bytes, ext);
        assert!(matches!(c.extract(), Err(HideAndSeekError::NoDataFound)));
        assert!(info::inspect(&c).unwrap().payloads.is_empty());
        assert!(
            analyze(&c).iter().all(|f| f.severity == Severity::Info),
            "{ext}: {:?}",
            analyze(&c)
        );
    }
}

#[test]
fn capacity_is_exact() {
    for ext in ["png", "bmp", "wav"] {
        let c = clean(ext);
        let cap = c.capacity().unwrap().unwrap();
        let overhead = payload::seal(&text(b""), &Protection::default())
            .unwrap()
            .len();
        let fits = vec![0xA5; cap - overhead];
        let bytes = c
            .hide(&[text(&fits)], &Protection::default(), c.format())
            .unwrap();
        let blob = load(&bytes, ext).extract().unwrap();
        assert_eq!(*payload::list(&blob)[0].open(None).unwrap().data, fits);

        let too_big = vec![0xA5; cap - overhead + 1];
        assert!(matches!(
            c.hide(&[text(&too_big)], &Protection::default(), c.format()),
            Err(HideAndSeekError::CapacityExceeded { .. })
        ));
        // Compression can make an oversized payload fit.
        let squash = Protection {
            compress: true,
            ..Default::default()
        };
        assert!(c.hide(&[text(&too_big)], &squash, c.format()).is_ok());
    }
}

#[test]
fn trailing_content_survives_embedding() {
    let mut mp3 = clean("mp3").bytes().to_vec();
    let mut tag = b"TAGMy Song".to_vec();
    tag.resize(128, 0);
    mp3.extend_from_slice(&tag);
    let c = load(&mp3, "mp3");
    assert!(analyze(&c).is_empty(), "a normal tag is not suspicious");
    let hidden = c
        .hide(&[text(b"x")], &Protection::default(), c.format())
        .unwrap();
    assert!(hidden.ends_with(&tag));
    let cleaned = load(&hidden, "mp3").sanitize(c.format()).unwrap();
    assert_eq!(cleaned.bytes, mp3);

    let mut jpg = clean("jpg").bytes().to_vec();
    jpg.extend_from_slice(b"motion photo video");
    let c = load(&jpg, "jpg");
    let hidden = c
        .hide(&[text(b"x")], &Protection::default(), c.format())
        .unwrap();
    assert!(hidden.ends_with(b"motion photo video"));
    assert!(load(&hidden, "jpg").extract().is_ok());
}

#[test]
fn wav_changes_only_low_bits() {
    let c = clean("wav");
    let hidden = c
        .hide(&[text(b"hello")], &Protection::default(), c.format())
        .unwrap();
    assert_eq!(hidden.len(), c.bytes().len());
    assert!(hidden.iter().zip(c.bytes()).all(|(a, b)| a ^ b <= 1));
}

#[test]
fn opaque_images_stay_opaque() {
    let mut rgb = image::RgbImage::new(64, 64);
    rgb.pixels_mut().for_each(|p| p.0 = [120, 130, 140]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.png");
    rgb.save(&path).unwrap();
    let c = Carrier::open(&path).unwrap();
    let hidden = c
        .hide(
            &[text(b"hello")],
            &Protection::default(),
            CarrierFormat::Png,
        )
        .unwrap();
    let img = image::load_from_memory(&hidden).unwrap();
    assert!(!img.color().has_alpha());
}

#[test]
fn output_format_must_keep_the_data() {
    let png = Carrier::open(&fixture("png")).unwrap();
    assert!(png.output_format(Path::new("a.jpg")).is_err());
    assert!(png.output_format(Path::new("a.gif")).is_err());
    assert_eq!(
        png.output_format(Path::new("a.BMP")).unwrap(),
        CarrierFormat::Bmp
    );
    assert_eq!(
        png.output_format(Path::new("a")).unwrap(),
        CarrierFormat::Png
    );
    let jpg = Carrier::open(&fixture("jpg")).unwrap();
    assert!(jpg.output_format(Path::new("a.jpeg")).is_ok());
    assert!(jpg.output_format(Path::new("a.png")).is_err());
}

#[test]
fn content_beats_extension() {
    let png = Carrier::open(&fixture("png")).unwrap();
    assert_eq!(load(png.bytes(), "jpg").format(), CarrierFormat::Png);
}

/// Damaged files must give errors, never panics or hangs.
#[test]
fn mangled_files_do_not_panic() {
    use rand::{rngs::StdRng, Rng, SeedableRng};
    let mut rng = StdRng::seed_from_u64(7);
    let exercise = |bytes: &[u8], ext: &str| {
        let c = load(bytes, ext);
        let _ = info::inspect(&c);
        let _ = analyze(&c);
        let _ = c.sanitize(c.format());
        let _ = c.hide(&[text(b"x")], &Protection::default(), c.format());
    };
    for ext in FORMATS {
        let good = std::fs::read(fixture(ext)).unwrap();
        for _ in 0..40 {
            exercise(&good[..rng.gen_range(0..good.len())], ext);
            let mut bad = good.clone();
            for _ in 0..rng.gen_range(1..12) {
                // Favour headers and tails, where the structure is.
                let i = match rng.gen_range(0..3) {
                    0 => rng.gen_range(0..64),
                    1 => bad.len() - rng.gen_range(1..200),
                    _ => rng.gen_range(0..bad.len()),
                };
                bad[i] = rng.gen();
            }
            exercise(&bad, ext);
        }
        exercise(b"", ext);
        exercise(b"ID3\x03\0\0\0\0\x7f\x7f", ext);
    }
}

#[test]
fn several_secrets_at_once_and_measured_changes() {
    use hideandseek_core::compare::{compare, difference_map};
    for ext in FORMATS {
        let c = clean(ext);
        let file = Secret {
            data: b"contents",
            filename: Some("a.txt"),
        };
        let out = c
            .hide(&[text(b"one"), file], &Protection::default(), c.format())
            .unwrap();
        let out = Carrier::from_bytes(c.format(), out);
        assert_eq!(payload::list(&out.extract().unwrap()).len(), 2, "{ext}");

        match compare(&c, &out).unwrap() {
            Some(d) => {
                assert_eq!(d.largest, 1, "{ext}");
                assert!(d.psnr.unwrap() > 50.0 && d.extent > 0.0 && d.extent < 0.2);
            }
            None => assert!(matches!(ext, "jpg" | "mp3")),
        }
        if ext == "png" {
            let map = difference_map(&c, &out, 48, 48).unwrap();
            assert_eq!(map.dimensions(), (48, 48));
            assert!(map.get_pixel(0, 0).0.contains(&255));
            assert_eq!(map.get_pixel(0, 47).0, [0, 0, 0]);
        }
    }
}
