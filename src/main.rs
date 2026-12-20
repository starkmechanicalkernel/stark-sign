// Stark Sign — sign PDFs with your own key, and check signed PDFs.
// Copyright 2026 Stark Mechanical Kernel (StarkMK) — https://starkmk.com
// Licensed under the Apache License 2.0. See LICENSE and NOTICE.

mod cms_sig;
mod keys;
mod pdf;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use der::{pem::LineEnding, EncodePem};
use std::{fs, path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(name = "stark-sign", version, about = "Sign PDFs with your own key, and check signed PDFs.\nBy Stark Mechanical Kernel (StarkMK) — https://starkmk.com")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create your signing key and certificate (once).
    Keygen {
        /// Your name, as it appears on signatures.
        #[arg(long)]
        name: String,
        /// Your email address (optional).
        #[arg(long)]
        email: Option<String>,
        /// Your company (optional).
        #[arg(long)]
        org: Option<String>,
        /// How many years the certificate is valid.
        #[arg(long, default_value_t = 5)]
        years: u64,
        /// Replace an existing key.
        #[arg(long)]
        force: bool,
    },
    /// Sign a PDF. The signed copy is saved next to it as NAME-signed.pdf.
    Sign {
        file: PathBuf,
        /// Where to save the signed copy.
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Why you are signing, e.g. "Approved".
        #[arg(long)]
        reason: Option<String>,
        /// Where you are signing, e.g. "Oslo".
        #[arg(long)]
        location: Option<String>,
        /// How to contact you.
        #[arg(long)]
        contact: Option<String>,
    },
    /// Check the signatures in a PDF.
    Verify {
        file: PathBuf,
        /// The signer's certificate you trust (from `stark-sign cert`). Without it, compare fingerprints yourself.
        #[arg(long)]
        trust: Option<PathBuf>,
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Save your public certificate, to send to people who check your signatures.
    Cert {
        #[arg(short, long, default_value = "my-certificate.pem")]
        out: PathBuf,
    },
    /// Show your signing identity.
    Whoami,
}

fn passphrase(confirm: bool) -> Result<String> {
    if let Ok(p) = std::env::var("STARK_SIGN_PASSPHRASE") { return Ok(p); }
    let p = rpassword::prompt_password("Passphrase for your signing key: ")?;
    if confirm {
        if p.chars().count() < 8 { bail!("use at least 8 characters"); }
        if rpassword::prompt_password("Type it again: ")? != p { bail!("the passphrases don't match"); }
    }
    Ok(p)
}

fn pdf_date() -> String {
    let t = time::OffsetDateTime::now_utc();
    format!("D:{:04}{:02}{:02}{:02}{:02}{:02}+00'00'", t.year(), t.month() as u8, t.day(), t.hour(), t.minute(), t.second())
}

fn run() -> Result<ExitCode> {
    match Cli::parse().cmd {
        Cmd::Keygen { name, email, org, years, force } => {
            if keys::key_path()?.exists() && !force {
                bail!("you already have a key at {} — use --force to replace it", keys::key_path()?.display());
            }
            let pass = passphrase(true)?;
            eprintln!("Creating a {}-bit key…", keys::KEY_BITS);
            let (key, cert) = keys::generate(&name, email.as_deref(), org.as_deref(), years)?;
            keys::save(&key, &cert, &pass)?;
            println!("Your signing key is ready.");
            println!("  Name         {}", keys::common_name(&cert));
            println!("  Fingerprint  {}", keys::fingerprint(&cert)?);
            println!("  Saved in     {}", keys::home()?.display());
            println!("Share your certificate with `stark-sign cert`, and keep your passphrase safe.");
        }
        Cmd::Sign { file, out, reason, location, contact } => {
            let input = fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let cert = keys::load_cert()?;
            let key = keys::load_key(&passphrase(false)?)?;
            let opt = pdf::SignOptions { name: Some(keys::common_name(&cert)), reason, location, contact, date: pdf_date() };
            let signed = pdf::sign(&input, &opt, |digest| cms_sig::sign(digest, &key, &cert))?;
            let out = out.unwrap_or_else(|| {
                let stem = file.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "document".into());
                file.with_file_name(format!("{stem}-signed.pdf"))
            });
            if out == file { bail!("choose a different output file — the original is never overwritten"); }
            fs::write(&out, &signed)?;
            // Check our own work before saying it's done.
            let found = pdf::find_signatures(&signed)?;
            let last = found.last().context("the signature could not be found after signing")?;
            cms_sig::verify(&last.contents, &pdf::signed_digest(&signed, last.byte_range)?)?;
            println!("Signed by {} → {}", keys::common_name(&cert), out.display());
        }
        Cmd::Verify { file, trust, json } => return verify(&file, trust.as_deref(), json),
        Cmd::Cert { out } => {
            let cert = keys::load_cert()?;
            fs::write(&out, cert.to_pem(LineEnding::LF)?)?;
            println!("Saved your certificate to {}", out.display());
            println!("Fingerprint {}", keys::fingerprint(&cert)?);
        }
        Cmd::Whoami => {
            let cert = keys::load_cert()?;
            let v = &cert.tbs_certificate.validity;
            println!("Name         {}", keys::common_name(&cert));
            println!("Subject      {}", cert.tbs_certificate.subject);
            println!("Valid        {} to {}", v.not_before, v.not_after);
            println!("Fingerprint  {}", keys::fingerprint(&cert)?);
            println!("Key folder   {}", keys::home()?.display());
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c { '"' => o.push_str("\\\""), '\\' => o.push_str("\\\\"), c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)), c => o.push(c) }
    }
    o.push('"');
    o
}

/// Exit codes: 0 every signature valid and covering the whole file (and trusted, if --trust),
/// 1 valid but changed afterwards or not the trusted signer, 2 invalid or no signatures.
fn verify(file: &std::path::Path, trust: Option<&std::path::Path>, json: bool) -> Result<ExitCode> {
    let bytes = fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let trusted = match trust { Some(p) => Some(keys::fingerprint(&keys::read_cert_file(p)?)?), None => None };
    let found = pdf::find_signatures(&bytes)?;
    if found.is_empty() {
        if json { println!("{{\"file\":{},\"signatures\":[],\"result\":\"unsigned\"}}", json_str(&file.display().to_string())); }
        else { println!("{}\n  No signatures found.", file.display()); }
        return Ok(ExitCode::from(2));
    }
    let mut worst = 0u8;
    let mut rows = vec![];
    if !json { println!("{}", file.display()); }
    for (i, f) in found.iter().enumerate() {
        let whole = f.byte_range[0] == 0 && f.byte_range[2] + f.byte_range[3] == bytes.len();
        let res = pdf::signed_digest(&bytes, f.byte_range).and_then(|d| cms_sig::verify(&f.contents, &d));
        match res {
            Err(e) => {
                worst = 2;
                if json { rows.push(format!("{{\"index\":{},\"valid\":false,\"error\":{}}}", i + 1, json_str(&e.to_string()))); }
                else { println!("\n  Signature {} of {} — INVALID\n    Problem      {e}", i + 1, found.len()); }
            }
            Ok(c) => {
                let fp = keys::fingerprint(&c.cert)?;
                let is_trusted = trusted.as_ref().map(|t| *t == fp);
                if !whole || is_trusted == Some(false) { worst = worst.max(1); }
                let who = keys::common_name(&c.cert);
                let when = c.signing_time.clone().or_else(|| f.date.clone()).unwrap_or_default();
                if json {
                    rows.push(format!(
                        "{{\"index\":{},\"valid\":true,\"signer\":{},\"subject\":{},\"signed_at\":{},\"reason\":{},\"location\":{},\"field\":{},\"covers_whole_file\":{},\"fingerprint_sha256\":{},\"trusted\":{}}}",
                        i + 1, json_str(&who), json_str(&c.cert.tbs_certificate.subject.to_string()), json_str(&when),
                        f.reason.as_deref().map(json_str).unwrap_or("null".into()), f.location.as_deref().map(json_str).unwrap_or("null".into()),
                        f.field.as_deref().map(json_str).unwrap_or("null".into()), whole, json_str(&fp),
                        is_trusted.map(|t| t.to_string()).unwrap_or("null".into())));
                } else {
                    println!("\n  Signature {} of {} — VALID", i + 1, found.len());
                    println!("    Signed by    {who}");
                    if !when.is_empty() { println!("    Signed at    {when}"); }
                    if let Some(r) = &f.reason { println!("    Reason       {r}"); }
                    if let Some(l) = &f.location { println!("    Location     {l}"); }
                    println!("    Covers       {}", if whole { "the whole document".to_string() } else { "an earlier version — the file was changed or added to after this signature".to_string() });
                    println!("    Fingerprint  {fp}");
                    println!("    Trusted      {}", match is_trusted {
                        Some(true) => "yes — matches the certificate you trust".to_string(),
                        Some(false) => "NO — this is not the certificate you trust".to_string(),
                        None => "not checked — compare the fingerprint with the signer, or use --trust".to_string(),
                    });
                }
            }
        }
    }
    if json {
        let result = ["valid", "changed-or-untrusted", "invalid"][worst as usize];
        println!("{{\"file\":{},\"result\":\"{result}\",\"signatures\":[{}]}}", json_str(&file.display().to_string()), rows.join(","));
    }
    Ok(ExitCode::from(worst))
}

fn main() -> ExitCode {
    match run() {
        Ok(c) => c,
        Err(e) => { eprintln!("stark-sign: {e:#}"); ExitCode::from(2) }
    }
}
