// Stark Sign — your signing key and certificate.
// Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the Apache License 2.0.

use anyhow::{bail, Context, Result};
use der::{pem::LineEnding, Decode, DecodePem, Encode, EncodePem};
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::{pkcs1v15::SigningKey, RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use spki::{EncodePublicKey, SubjectPublicKeyInfoOwned};
use std::{fs, path::PathBuf, str::FromStr, time::Duration};
use x509_cert::{
    builder::{Builder, CertificateBuilder, Profile},
    ext::pkix::{name::GeneralName, SubjectAltName},
    name::Name,
    serial_number::SerialNumber,
    time::Validity,
    Certificate,
};

pub const KEY_BITS: usize = 3072;

/// Where the key and certificate live: $STARK_SIGN_HOME, or the user's config folder.
pub fn home() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("STARK_SIGN_HOME") {
        return Ok(PathBuf::from(p));
    }
    Ok(dirs::config_dir().context("no config folder on this system")?.join("stark-sign"))
}
pub fn key_path() -> Result<PathBuf> { Ok(home()?.join("key.pem")) }
pub fn cert_path() -> Result<PathBuf> { Ok(home()?.join("certificate.pem")) }

/// Escape characters that are special in a distinguished name (RFC 4514).
fn dn_escape(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=') || (i == 0 && matches!(c, ' ' | '#')) {
            out.push('\\');
        }
        out.push(c);
    }
    out.trim_end().to_string()
}

/// Create a new RSA key and a self-signed certificate for signing documents.
pub fn generate(name: &str, email: Option<&str>, org: Option<&str>, years: u64)
    -> Result<(RsaPrivateKey, Certificate)> {
    if name.trim().is_empty() { bail!("a name is required"); }
    let mut rng = rand::thread_rng();
    let key = RsaPrivateKey::new(&mut rng, KEY_BITS).context("creating the key")?;
    let public = RsaPublicKey::from(&key);

    let mut dn = format!("CN={}", dn_escape(name));
    if let Some(o) = org.filter(|o| !o.trim().is_empty()) { dn.push_str(&format!(",O={}", dn_escape(o))); }
    let subject = Name::from_str(&dn).context("building the certificate name")?;

    let mut serial = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rng, &mut serial);
    serial[0] &= 0x7f; // positive
    let serial = SerialNumber::new(&serial)?;
    let validity = Validity::from_now(Duration::from_secs(years * 365 * 24 * 3600))?;
    let spki = SubjectPublicKeyInfoOwned::from_der(&public.to_public_key_der()?.to_vec())?;

    let signer = SigningKey::<Sha256>::new(key.clone());
    // A self-signed end certificate: key usage is digital signature + non-repudiation, not a CA.
    let profile = Profile::Leaf { issuer: subject.clone(), enable_key_agreement: false, enable_key_encipherment: false };
    let mut builder = CertificateBuilder::new(profile, serial, validity, subject, spki, &signer)?;
    if let Some(e) = email.filter(|e| !e.trim().is_empty()) {
        let ia5 = der::asn1::Ia5String::new(e.trim()).context("the email address must be plain ASCII")?;
        builder.add_extension(&SubjectAltName(vec![GeneralName::Rfc822Name(ia5)]))?;
    }
    let cert = builder.build::<rsa::pkcs1v15::Signature>()?;
    Ok((key, cert))
}

pub fn save(key: &RsaPrivateKey, cert: &Certificate, passphrase: &str) -> Result<()> {
    let dir = home()?;
    fs::create_dir_all(&dir)?;
    let pem = key.to_pkcs8_encrypted_pem(&mut rand::thread_rng(), passphrase, LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("protecting the key: {e}"))?;
    write_private(&key_path()?, pem.as_bytes())?;
    fs::write(cert_path()?, cert.to_pem(LineEnding::LF)?)?;
    Ok(())
}

#[cfg(unix)]
fn write_private(path: &PathBuf, data: &[u8]) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.write_all(data)?;
    Ok(())
}
#[cfg(not(unix))]
fn write_private(path: &PathBuf, data: &[u8]) -> Result<()> { fs::write(path, data)?; Ok(()) }

pub fn load_cert() -> Result<Certificate> {
    let p = cert_path()?;
    let pem = fs::read_to_string(&p).with_context(|| format!("no certificate at {} — run `stark-sign keygen` first", p.display()))?;
    Ok(Certificate::from_pem(pem)?)
}

pub fn load_key(passphrase: &str) -> Result<RsaPrivateKey> {
    let p = key_path()?;
    let pem = fs::read_to_string(&p).with_context(|| format!("no key at {} — run `stark-sign keygen` first", p.display()))?;
    RsaPrivateKey::from_pkcs8_encrypted_pem(&pem, passphrase)
        .map_err(|_| anyhow::anyhow!("wrong passphrase, or the key file is damaged"))
}

/// Read a certificate from a PEM or DER file.
pub fn read_cert_file(path: &std::path::Path) -> Result<Certificate> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    if bytes.starts_with(b"-----BEGIN") {
        Ok(Certificate::from_pem(&bytes)?)
    } else {
        Ok(Certificate::from_der(&bytes)?)
    }
}

/// SHA-256 fingerprint of a certificate, as AB:CD:… — what people compare to trust a signer.
pub fn fingerprint(cert: &Certificate) -> Result<String> {
    let d = Sha256::digest(cert.to_der()?);
    Ok(d.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}

/// The common name (CN) in a certificate's subject, or the whole subject if there is none.
pub fn common_name(cert: &Certificate) -> String {
    let subject = cert.tbs_certificate.subject.to_string();
    subject.split(',').find_map(|p| p.trim().strip_prefix("CN=").map(str::to_string)).unwrap_or(subject)
}
