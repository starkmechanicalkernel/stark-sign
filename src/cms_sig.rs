// Stark Sign — the CMS (PKCS #7) signature that goes inside the PDF.
// Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the Apache License 2.0.

use anyhow::{anyhow, bail, Context, Result};
use cms::{
    builder::{create_signing_time_attribute, SignedDataBuilder, SignerInfoBuilder},
    cert::{CertificateChoices, IssuerAndSerialNumber},
    content_info::ContentInfo,
    signed_data::{EncapsulatedContentInfo, SignedData, SignerIdentifier},
};
use const_oid::{db::rfc5911::ID_DATA, db::rfc5912, ObjectIdentifier};
use der::{asn1::OctetStringRef, Encode, SliceReader};
use rsa::{pkcs1v15, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
use signature::Verifier;
use spki::{AlgorithmIdentifierOwned, DecodePublicKey};
use x509_cert::Certificate;

const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const SIGNING_TIME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");

/// Build a detached CMS SignedData over a SHA-256 digest of the signed bytes.
pub fn sign(digest: &[u8], key: &RsaPrivateKey, cert: &Certificate) -> Result<Vec<u8>> {
    let content = EncapsulatedContentInfo { econtent_type: ID_DATA, econtent: None };
    let digest_alg = AlgorithmIdentifierOwned { oid: rfc5912::ID_SHA_256, parameters: None };
    let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: cert.tbs_certificate.issuer.clone(),
        serial_number: cert.tbs_certificate.serial_number.clone(),
    });
    let signer = pkcs1v15::SigningKey::<Sha256>::new(key.clone());
    let mut info = SignerInfoBuilder::new(&signer, sid, digest_alg.clone(), &content, Some(digest))
        .map_err(|e| anyhow!("preparing the signature: {e}"))?;
    info.add_signed_attribute(create_signing_time_attribute().map_err(|e| anyhow!("{e}"))?)
        .map_err(|e| anyhow!("{e}"))?;
    let signed: ContentInfo = SignedDataBuilder::new(&content)
        .add_digest_algorithm(digest_alg).map_err(|e| anyhow!("{e}"))?
        .add_certificate(CertificateChoices::Certificate(cert.clone())).map_err(|e| anyhow!("{e}"))?
        .add_signer_info::<pkcs1v15::SigningKey<Sha256>, pkcs1v15::Signature>(info).map_err(|e| anyhow!("{e}"))?
        .build().map_err(|e| anyhow!("building the signature: {e}"))?;
    Ok(signed.to_der()?)
}

pub struct Checked {
    pub cert: Certificate,
    pub signing_time: Option<String>,
}

/// Verify a detached CMS signature (as found in a PDF /Contents, possibly zero-padded)
/// against the SHA-256 digest of the signed byte ranges.
pub fn verify(blob: &[u8], digest: &[u8]) -> Result<Checked> {
    let mut reader = SliceReader::new(blob).map_err(|e| anyhow!("{e}"))?;
    let ci = <ContentInfo as der::Decode>::decode(&mut reader).context("the signature data is not valid CMS")?;
    if ci.content_type != const_oid::db::rfc5911::ID_SIGNED_DATA { bail!("the signature is not CMS SignedData"); }
    let sd: SignedData = ci.content.decode_as().context("reading SignedData")?;
    let si = sd.signer_infos.0.iter().next().ok_or_else(|| anyhow!("the signature has no signer"))?;
    if si.digest_alg.oid != rfc5912::ID_SHA_256 {
        bail!("unsupported digest {} (Stark Sign checks SHA-256 signatures)", si.digest_alg.oid);
    }
    let attrs = si.signed_attrs.as_ref().ok_or_else(|| anyhow!("the signature has no signed attributes"))?;

    let mut md_ok = false;
    let mut signing_time = None;
    for a in attrs.iter() {
        if a.oid == MESSAGE_DIGEST {
            let v = a.values.iter().next().ok_or_else(|| anyhow!("empty message digest"))?;
            let os: OctetStringRef = v.decode_as()?;
            if os.as_bytes() != digest { bail!("the document was changed after it was signed (digest mismatch)"); }
            md_ok = true;
        } else if a.oid == SIGNING_TIME {
            if let Some(v) = a.values.iter().next() {
                if let Ok(t) = v.decode_as::<der::asn1::UtcTime>() { signing_time = Some(x509_cert::time::Time::from(t).to_string()); }
                else if let Ok(t) = v.decode_as::<der::asn1::GeneralizedTime>() { signing_time = Some(x509_cert::time::Time::from(t).to_string()); }
            }
        }
    }
    if !md_ok { bail!("the signature has no message digest"); }

    // Find the signer's certificate.
    let cert = sd.certificates.as_ref().and_then(|set| set.0.iter().find_map(|c| match c {
        CertificateChoices::Certificate(c) => {
            let ok = match &si.sid {
                SignerIdentifier::IssuerAndSerialNumber(isn) =>
                    c.tbs_certificate.issuer == isn.issuer && c.tbs_certificate.serial_number == isn.serial_number,
                _ => true,
            };
            ok.then(|| c.clone())
        }
        _ => None,
    })).ok_or_else(|| anyhow!("the signer's certificate is not included"))?;

    let sig_oid = si.signature_algorithm.oid;
    if sig_oid != rfc5912::RSA_ENCRYPTION && sig_oid != rfc5912::SHA_256_WITH_RSA_ENCRYPTION {
        bail!("unsupported signature algorithm {sig_oid} (Stark Sign checks RSA signatures)");
    }
    let spki_der = cert.tbs_certificate.subject_public_key_info.to_der()?;
    let public = RsaPublicKey::from_public_key_der(&spki_der).context("the certificate's key is not RSA")?;
    let vk = pkcs1v15::VerifyingKey::<Sha256>::new(public);
    let sig = pkcs1v15::Signature::try_from(si.signature.as_bytes()).map_err(|e| anyhow!("{e}"))?;
    let signed_bytes = attrs.to_der()?; // re-encoded as a DER SET, as the signature requires
    vk.verify(&signed_bytes, &sig).map_err(|_| anyhow!("the signature does not match (wrong key or altered data)"))?;
    Ok(Checked { cert, signing_time })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn sign_then_verify_and_reject_other_data() {
        let (key, cert) = crate::keys::generate("Test Signer", Some("test@example.com"), Some("StarkMK"), 1).unwrap();
        let d = Sha256::digest(b"hello pdf");
        let blob = sign(&d, &key, &cert).unwrap();
        let mut padded = blob.clone();
        padded.extend(std::iter::repeat(0).take(500)); // PDFs pad /Contents with zeros
        let ok = verify(&padded, &d).unwrap();
        assert_eq!(crate::keys::common_name(&ok.cert), "Test Signer");
        assert!(ok.signing_time.is_some());
        let other = Sha256::digest(b"hello pdf!");
        assert!(verify(&padded, &other).is_err());
    }
}
