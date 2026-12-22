// Uses the finished program the way a person does: make a key, sign, check, and try to cheat.
use lopdf::{dictionary, Document, Object, Stream};
use std::{fs, path::{Path, PathBuf}, process::{Command, Output}};

fn folder(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("stark-sign-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}
fn run(home: &Path, pass: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_stark-sign")).args(args).env("STARK_SIGN_HOME", home).env("STARK_SIGN_PASSPHRASE", pass).output().unwrap()
}
fn text(o: &Output) -> String { format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)) }
fn pdf(words: &str) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages = doc.new_object_id();
    let content = doc.add_object(Stream::new(dictionary! {}, format!("BT ({words}) Tj ET").into_bytes()));
    let page = doc.add_object(dictionary! { "Type" => "Page", "Parent" => pages, "Contents" => content, "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()] });
    doc.objects.insert(pages, Object::Dictionary(dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 }));
    let root = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
    doc.trailer.set("Root", root);
    let mut out = vec![];
    doc.save_to(&mut out).unwrap();
    out
}
fn at(hay: &[u8], needle: &[u8]) -> usize { hay.windows(needle.len()).position(|w| w == needle).unwrap() }

#[test]
fn sign_check_and_cheat() {
    let d = folder("all");
    let (ada, eve) = (d.join("ada"), d.join("eve"));
    let p = |n: &str| d.join(n).to_str().unwrap().to_string();
    let code = |file: &str, extra: &[&str]| { let mut a = vec!["verify", file]; a.extend(extra); run(&ada, "", &a).status.code().unwrap() };

    // Keys
    assert!(run(&ada, "a long passphrase", &["keygen", "--name", "Ada \"Å\" Lovelace"]).status.success());
    assert!(run(&eve, "another passphrase", &["keygen", "--name", "Ada \"Å\" Lovelace"]).status.success(), "anyone can type any name");
    let before = fs::read(ada.join("key.pem")).unwrap();
    assert!(!run(&ada, "x", &["keygen", "--name", "Oops"]).status.success(), "a key is never replaced by accident");
    assert_eq!(before, fs::read(ada.join("key.pem")).unwrap());
    assert!(String::from_utf8_lossy(&before).contains("ENCRYPTED PRIVATE KEY"));
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; assert_eq!(fs::metadata(ada.join("key.pem")).unwrap().permissions().mode() & 0o077, 0, "only the owner can read the key"); }

    // Signing
    let original = pdf("Pay 100");
    fs::write(p("deal.pdf"), &original).unwrap();
    assert!(!run(&ada, "wrong passphrase", &["sign", &p("deal.pdf")]).status.success());
    assert!(!d.join("deal-signed.pdf").exists(), "nothing is written with a wrong passphrase");
    assert!(!run(&ada, "a long passphrase", &["sign", &p("deal.pdf"), "--out", &p("deal.pdf")]).status.success());
    let o = run(&ada, "a long passphrase", &["sign", &p("deal.pdf"), "--reason", "Approved", "--location", "Ålesund"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(fs::read(p("deal.pdf")).unwrap(), original, "the original is never changed");

    // Checking
    let signed = p("deal-signed.pdf");
    assert_eq!(code(&signed, &[]), 0);
    assert!(run(&ada, "", &["cert", "--out", &p("ada.pem")]).status.success() && run(&eve, "", &["cert", "--out", &p("eve.pem")]).status.success());
    assert_eq!(code(&signed, &["--trust", &p("ada.pem")]), 0);
    assert_eq!(code(&signed, &["--trust", &p("eve.pem")]), 1, "same name, other key");
    let j = String::from_utf8(run(&ada, "", &["verify", &signed, "--json"]).stdout).unwrap();
    assert!(j.contains("\"result\":\"valid\"") && j.contains("Ålesund") && j.contains("\"covers_whole_file\":true"), "{j}");

    // Cheating
    let good = fs::read(&signed).unwrap();
    let try_it = |name: &str, bytes: &[u8]| { fs::write(p(name), bytes).unwrap(); code(&p(name), &[]) };
    let mut b = good.clone(); let i = at(&b, b"Pay 100"); b[i + 4] = b'9';
    assert_eq!(try_it("amount.pdf", &b), 2, "a changed amount");
    let mut b = good.clone(); b.extend_from_slice(b"\n% added later\n");
    assert_eq!(try_it("added.pdf", &b), 1, "something added at the end");
    assert_ne!(try_it("cut.pdf", &good[..good.len() - 40]), 0, "a file cut short");
    let mut b = good.clone(); let i = at(&b, b"/Contents <") + 40; b[i] = if b[i] == b'0' { b'1' } else { b'0' };
    assert_eq!(try_it("signature.pdf", &b), 2, "a changed signature");
    assert_eq!(try_it("plain.pdf", &original), 2, "no signature");
    assert_eq!(try_it("not.pdf", b"hello"), 2, "not a PDF");
}

/// The room kept for the signature isn't covered by it, so nothing but the signature may be there.
#[test]
fn nothing_can_hide_next_to_the_signature() {
    let d = folder("hide");
    let home = d.join("k");
    let p = |n: &str| d.join(n).to_str().unwrap().to_string();
    assert!(run(&home, "a long passphrase", &["keygen", "--name", "Ada"]).status.success());
    fs::write(p("a.pdf"), pdf("Hello")).unwrap();
    assert!(run(&home, "a long passphrase", &["sign", &p("a.pdf")]).status.success());
    let mut b = fs::read(p("a-signed.pdf")).unwrap();
    let start = at(&b, b"/Contents <") + 10;
    let end = start + b[start..].iter().position(|c| *c == b'>').unwrap();
    let hidden = b"> /Reason (I agree to everything) /Pad <";
    let from = end - hidden.len() - 100;
    assert!(b[from - 100..end].iter().all(|c| *c == b'0'), "this is unused room");
    b[from..from + hidden.len()].copy_from_slice(hidden);
    fs::write(p("b.pdf"), &b).unwrap();
    let o = run(&home, "", &["verify", &p("b.pdf")]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
}
