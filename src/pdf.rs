// Stark Sign — adding a signature to a PDF, and finding signatures in one.
// Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the Apache License 2.0.
//
// A signature is added as an *incremental update*: the original file is kept byte for byte,
// and new objects (signature, signature field, updated page / form / catalog) plus a new
// cross-reference section are appended. The signature covers every byte of the file except
// the hex string that holds the signature itself (/ByteRange).

use anyhow::{anyhow, bail, Context, Result};
use lopdf::{Dictionary, Document, Object, ObjectId};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Room reserved for the CMS signature (bytes). RSA-3072 + certificate needs about 2 KB.
pub const SIG_SPACE: usize = 16384;
const BR_PLACEHOLDER: &str = "[0 ********** ********** **********]";

pub struct SignOptions {
    pub name: Option<String>,
    pub reason: Option<String>,
    pub location: Option<String>,
    pub contact: Option<String>,
    pub date: String, // PDF date, e.g. D:20261220151000+00'00'
}

/// Sign `input`. `make_cms` receives the SHA-256 digest of the signed bytes and returns the CMS blob.
pub fn sign(input: &[u8], opt: &SignOptions, make_cms: impl FnOnce(&[u8]) -> Result<Vec<u8>>) -> Result<Vec<u8>> {
    let doc = Document::load_mem(input).context("this file could not be read as a PDF")?;
    if doc.trailer.get(b"Encrypt").is_ok() { bail!("password-protected (encrypted) PDFs can't be signed yet"); }
    let prev = find_startxref(input)?;
    let xref_is_stream = !input[prev..].trim_ascii_start().starts_with(b"xref");

    let root_id = doc.trailer.get(b"Root").and_then(Object::as_reference).context("the PDF has no catalog")?;
    let mut catalog = doc.get_object(root_id)?.as_dict()?.clone();
    let pages = doc.get_pages();
    let page_id = *pages.values().next().ok_or_else(|| anyhow!("the PDF has no pages"))?;
    let mut page = doc.get_object(page_id)?.as_dict()?.clone();

    let size = doc.trailer.get(b"Size").and_then(Object::as_i64).unwrap_or(0).max(0) as u32;
    let mut next = (doc.max_id + 1).max(size);
    let mut alloc = || { let id = (next, 0u16); next += 1; id };

    // Form (AcroForm): reuse it if it is a separate object, otherwise make one.
    let (acro_id, mut acro, catalog_changes) = match catalog.get(b"AcroForm") {
        Ok(Object::Reference(r)) => (*r, doc.get_object(*r)?.as_dict()?.clone(), false),
        Ok(Object::Dictionary(d)) => (alloc(), d.clone(), true),
        _ => (alloc(), Dictionary::new(), true),
    };
    let mut fields = match acro.get(b"Fields") {
        Ok(Object::Array(a)) => a.clone(),
        Ok(Object::Reference(r)) => doc.get_object(*r)?.as_array()?.clone(),
        _ => vec![],
    };
    let taken: Vec<Vec<u8>> = fields.iter().filter_map(|f| f.as_reference().ok())
        .filter_map(|r| doc.get_object(r).ok()?.as_dict().ok()?.get(b"T").ok()?.as_str().ok().map(<[u8]>::to_vec))
        .collect();
    let field_name = (1..).map(|n| format!("Signature{n}")).find(|n| !taken.iter().any(|t| t == n.as_bytes())).unwrap();

    let sig_id = alloc();
    let widget_id = alloc();

    let mut annots = match page.get(b"Annots") {
        Ok(Object::Array(a)) => a.clone(),
        Ok(Object::Reference(r)) => doc.get_object(*r)?.as_array()?.clone(),
        _ => vec![],
    };
    annots.push(Object::Reference(widget_id));
    page.set("Annots", Object::Array(annots));
    fields.push(Object::Reference(widget_id));
    acro.set("Fields", Object::Array(fields));
    acro.set("SigFlags", Object::Integer(3));
    if catalog_changes { catalog.set("AcroForm", Object::Reference(acro_id)); }

    let mut widget = Dictionary::new();
    widget.set("Type", Object::Name(b"Annot".to_vec()));
    widget.set("Subtype", Object::Name(b"Widget".to_vec()));
    widget.set("FT", Object::Name(b"Sig".to_vec()));
    widget.set("T", text(&field_name));
    widget.set("V", Object::Reference(sig_id));
    widget.set("F", Object::Integer(132)); // print + locked
    widget.set("Rect", Object::Array(vec![0.into(), 0.into(), 0.into(), 0.into()]));
    widget.set("P", Object::Reference(page_id));

    // The signature dictionary is written by hand so the placeholders sit at known places.
    let mut sig = format!("<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /ByteRange {BR_PLACEHOLDER} /Contents <{}> /M ",
        "0".repeat(SIG_SPACE * 2)).into_bytes();
    write_obj(&mut sig, &text(&opt.date))?;
    for (k, v) in [("Name", &opt.name), ("Reason", &opt.reason), ("Location", &opt.location), ("ContactInfo", &opt.contact)] {
        if let Some(v) = v.as_deref().filter(|v| !v.trim().is_empty()) {
            sig.extend_from_slice(format!(" /{k} ").as_bytes());
            write_obj(&mut sig, &text(v))?;
        }
    }
    sig.extend_from_slice(b" /Prop_Build << /App << /Name /StarkSign /REx (1.0.0) >> >> >>");

    // Append the update.
    let mut out = input.to_vec();
    if !out.ends_with(b"\n") { out.push(b'\n'); }
    let mut offsets: BTreeMap<ObjectId, usize> = BTreeMap::new();
    let mut put = |out: &mut Vec<u8>, id: ObjectId, body: &[u8]| {
        offsets.insert(id, out.len());
        out.extend_from_slice(format!("{} {} obj\n", id.0, id.1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    };
    let ser = |o: &Object| -> Result<Vec<u8>> { let mut v = vec![]; write_obj(&mut v, o)?; Ok(v) };
    put(&mut out, page_id, &ser(&Object::Dictionary(page))?);
    put(&mut out, acro_id, &ser(&Object::Dictionary(acro))?);
    if catalog_changes { put(&mut out, root_id, &ser(&Object::Dictionary(catalog))?); }
    put(&mut out, widget_id, &ser(&Object::Dictionary(widget))?);
    let sig_offset = out.len();
    put(&mut out, sig_id, &sig);

    let mut tail = String::new();
    let extra = |tail: &mut String, key: &str| -> Result<()> {
        if let Ok(v) = doc.trailer.get(key.as_bytes()) {
            let s = ser(v)?; tail.push_str(&format!(" /{key} {}", String::from_utf8_lossy(&s)));
        }
        Ok(())
    };
    extra(&mut tail, "Info")?;
    extra(&mut tail, "ID")?;

    if xref_is_stream {
        let xref_id = alloc();
        let mut ids: Vec<(ObjectId, usize)> = offsets.iter().map(|(k, v)| (*k, *v)).collect();
        let xref_offset = out.len();
        ids.push((xref_id, xref_offset));
        ids.sort();
        let new_size = ids.iter().map(|(id, _)| id.0 + 1).max().unwrap().max(size);
        let mut data = vec![];
        let mut index = String::new();
        for run in runs(&ids) {
            index.push_str(&format!("{} {} ", run[0].0 .0, run.len()));
            for (id, off) in run {
                data.push(1u8);
                data.extend_from_slice(&(u32::try_from(*off).context("file too large")?).to_be_bytes());
                data.extend_from_slice(&id.1.to_be_bytes());
            }
        }
        out.extend_from_slice(format!(
            "{} 0 obj\n<< /Type /XRef /Size {new_size} /W [1 4 2] /Index [{}] /Root {} {} R /Prev {prev}{tail} /Length {} >>\nstream\n",
            xref_id.0, index.trim_end(), root_id.0, root_id.1, data.len()).as_bytes());
        out.extend_from_slice(&data);
        out.extend_from_slice(format!("\nendstream\nendobj\nstartxref\n{xref_offset}\n%%EOF\n").as_bytes());
    } else {
        let ids: Vec<(ObjectId, usize)> = offsets.iter().map(|(k, v)| (*k, *v)).collect();
        let new_size = ids.iter().map(|(id, _)| id.0 + 1).max().unwrap().max(size);
        let xref_offset = out.len();
        out.extend_from_slice(b"xref\n");
        for run in runs(&ids) {
            out.extend_from_slice(format!("{} {}\n", run[0].0 .0, run.len()).as_bytes());
            for (id, off) in run { out.extend_from_slice(format!("{off:010} {:05} n\r\n", id.1).as_bytes()); }
        }
        out.extend_from_slice(format!("trailer\n<< /Size {new_size} /Root {} {} R /Prev {prev}{tail} >>\nstartxref\n{xref_offset}\n%%EOF\n",
            root_id.0, root_id.1).as_bytes());
    }

    // Fill in /ByteRange, hash, then place the signature.
    let br_pos = sig_offset + find(&out[sig_offset..], BR_PLACEHOLDER.as_bytes()).context("internal: no ByteRange")?;
    let c_start = sig_offset + find(&out[sig_offset..], b"/Contents <").context("internal: no Contents")? + b"/Contents ".len();
    let c_end = c_start + SIG_SPACE * 2 + 2; // includes < and >
    let total = out.len();
    let br = format!("[0 {:<10} {:<10} {:<10}]", c_start, c_end, total - c_end);
    if br.len() != BR_PLACEHOLDER.len() { bail!("file too large to sign"); }
    out[br_pos..br_pos + br.len()].copy_from_slice(br.as_bytes());

    let mut h = Sha256::new();
    h.update(&out[..c_start]);
    h.update(&out[c_end..]);
    let cms = make_cms(&h.finalize())?;
    if cms.len() > SIG_SPACE { bail!("the signature is larger than the reserved space"); }
    let hexed = hex::encode_upper(&cms);
    out[c_start + 1..c_start + 1 + hexed.len()].copy_from_slice(hexed.as_bytes());
    Ok(out)
}

#[allow(dead_code)]
pub struct Found {
    pub field: Option<String>,
    pub byte_range: [usize; 4],
    pub contents: Vec<u8>,
    pub name: Option<String>,
    pub reason: Option<String>,
    pub location: Option<String>,
    pub date: Option<String>,
    pub sub_filter: String,
}

/// Every signature in the file, oldest first.
pub fn find_signatures(bytes: &[u8]) -> Result<Vec<Found>> {
    let doc = Document::load_mem(bytes).context("this file could not be read as a PDF")?;
    // Field names, by the signature object they point to.
    let mut names: BTreeMap<ObjectId, String> = BTreeMap::new();
    for obj in doc.objects.values() {
        if let Ok(d) = obj.as_dict() {
            if let (Ok(Object::Reference(v)), Ok(t)) = (d.get(b"V"), d.get(b"T").and_then(Object::as_str)) {
                names.insert(*v, decode_text(t));
            }
        }
    }
    let mut found = vec![];
    for (id, obj) in &doc.objects {
        let Ok(d) = obj.as_dict() else { continue };
        let (Ok(br), Ok(Object::String(contents, _))) = (d.get(b"ByteRange").and_then(Object::as_array), d.get(b"Contents")) else { continue };
        let nums: Vec<usize> = br.iter().filter_map(|o| o.as_i64().ok()).filter(|n| *n >= 0).map(|n| n as usize).collect();
        if nums.len() != 4 { continue; }
        let s = |k: &[u8]| d.get(k).ok().and_then(|o| o.as_str().ok()).map(decode_text);
        found.push(Found {
            field: names.get(id).cloned(),
            byte_range: [nums[0], nums[1], nums[2], nums[3]],
            contents: contents.clone(),
            name: s(b"Name"), reason: s(b"Reason"), location: s(b"Location"), date: s(b"M"),
            sub_filter: d.get(b"SubFilter").ok().and_then(|o| o.as_name().ok()).map(|n| String::from_utf8_lossy(n).into_owned()).unwrap_or_default(),
        });
    }
    found.sort_by_key(|f| f.byte_range[2] + f.byte_range[3]);
    Ok(found)
}

/// SHA-256 over the two signed ranges, after checking the ranges make sense.
pub fn signed_digest(bytes: &[u8], br: [usize; 4]) -> Result<Vec<u8>> {
    let [a, b, c, d] = br;
    if a != 0 || b + 2 > c || c.checked_add(d).map_or(true, |e| e > bytes.len()) { bail!("the signed byte ranges are invalid"); }
    if bytes.get(b) != Some(&b'<') || bytes.get(c - 1) != Some(&b'>') { bail!("the signed byte ranges don't line up with the signature"); }
    // Nothing protects the room between the two ranges, so it may hold the signature's digits and nothing else.
    if !bytes[b + 1..c - 1].iter().all(|x| x.is_ascii_hexdigit() || x.is_ascii_whitespace()) { bail!("something was added in the room kept for the signature"); }
    let mut h = Sha256::new();
    h.update(&bytes[..b]);
    h.update(&bytes[c..c + d]);
    Ok(h.finalize().to_vec())
}

// ---------- helpers ----------

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> { hay.windows(needle.len()).position(|w| w == needle) }

fn find_startxref(bytes: &[u8]) -> Result<usize> {
    let tail_start = bytes.len().saturating_sub(4096);
    let tail = &bytes[tail_start..];
    let pos = tail.windows(9).rposition(|w| w == b"startxref").ok_or_else(|| anyhow!("the PDF has no startxref"))?;
    let rest = std::str::from_utf8(&tail[pos + 9..]).unwrap_or("");
    let n: usize = rest.split_whitespace().next().and_then(|s| s.parse().ok()).ok_or_else(|| anyhow!("unreadable startxref"))?;
    if n >= bytes.len() { bail!("startxref points outside the file"); }
    Ok(n)
}

fn runs(ids: &[(ObjectId, usize)]) -> Vec<&[(ObjectId, usize)]> {
    let mut out = vec![];
    let mut start = 0;
    for i in 1..=ids.len() {
        if i == ids.len() || ids[i].0 .0 != ids[i - 1].0 .0 + 1 { out.push(&ids[start..i]); start = i; }
    }
    out
}

/// A PDF text string: plain bytes when ASCII, UTF-16BE with a byte-order mark otherwise.
fn text(s: &str) -> Object {
    if s.is_ascii() { return Object::string_literal(s.as_bytes().to_vec()); }
    let mut b = vec![0xFE, 0xFF];
    for u in s.encode_utf16() { b.extend_from_slice(&u.to_be_bytes()); }
    Object::String(b, lopdf::StringFormat::Hexadecimal)
}

fn decode_text(b: &[u8]) -> String {
    if b.starts_with(&[0xFE, 0xFF]) {
        let u: Vec<u16> = b[2..].chunks(2).filter(|c| c.len() == 2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&u);
    }
    if let Ok(s) = std::str::from_utf8(b) { return s.to_string(); }
    b.iter().map(|&c| c as char).collect()
}

/// Write a (non-stream) PDF object.
fn write_obj(out: &mut Vec<u8>, o: &Object) -> Result<()> {
    match o {
        Object::Null => out.extend_from_slice(b"null"),
        Object::Boolean(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Object::Integer(i) => out.extend_from_slice(i.to_string().as_bytes()),
        Object::Real(r) => {
            let s = format!("{:.6}", r);
            let s = s.trim_end_matches('0').trim_end_matches('.');
            out.extend_from_slice(if s.is_empty() || s == "-" { b"0" } else { s.as_bytes() });
        }
        Object::Name(n) => {
            out.push(b'/');
            for &c in n {
                if (0x21..=0x7e).contains(&c) && !b"#()<>[]{}/%".contains(&c) { out.push(c); }
                else { out.extend_from_slice(format!("#{c:02X}").as_bytes()); }
            }
        }
        Object::String(s, _) => { out.push(b'<'); out.extend_from_slice(hex::encode_upper(s).as_bytes()); out.push(b'>'); }
        Object::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() { if i > 0 { out.push(b' '); } write_obj(out, x)?; }
            out.push(b']');
        }
        Object::Dictionary(d) => {
            out.extend_from_slice(b"<<");
            for (k, v) in d.iter() { out.push(b' '); write_obj(out, &Object::Name(k.clone()))?; out.push(b' '); write_obj(out, v)?; }
            out.extend_from_slice(b" >>");
        }
        Object::Reference((id, gen)) => out.extend_from_slice(format!("{id} {gen} R").as_bytes()),
        Object::Stream(_) => bail!("unexpected stream inside a page, form or catalog"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::{dictionary, Stream};

    fn sample_pdf() -> Vec<u8> {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(dictionary! { "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica" });
        let content = doc.add_object(Stream::new(dictionary! {}, b"BT /F1 24 Tf 72 720 Td (Hello) Tj ET".to_vec()));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page", "Parent" => pages_id, "Contents" => content,
            "Resources" => dictionary! { "Font" => dictionary! { "F1" => font_id } },
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        });
        doc.objects.insert(pages_id, Object::Dictionary(dictionary! { "Type" => "Pages", "Kids" => vec![page_id.into()], "Count" => 1 }));
        let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
        doc.trailer.set("Root", catalog);
        let mut out = vec![];
        doc.save_to(&mut out).unwrap();
        out
    }

    #[test]
    fn sign_verify_tamper_and_countersign() {
        let (key, cert) = crate::keys::generate("Ada", None, None, 1).unwrap();
        let opt = SignOptions { name: Some("Ada".into()), reason: Some("Approved".into()), location: Some("Ålesund".into()), contact: None, date: "D:20261220120000+00'00'".into() };
        let input = sample_pdf();
        let signed = sign(&input, &opt, |d| crate::cms_sig::sign(d, &key, &cert)).unwrap();
        assert!(signed.starts_with(&input), "the original bytes must be kept unchanged");

        let found = find_signatures(&signed).unwrap();
        assert_eq!(found.len(), 1);
        let f = &found[0];
        assert_eq!(f.byte_range[2] + f.byte_range[3], signed.len());
        assert_eq!(f.location.as_deref(), Some("Ålesund"));
        assert_eq!(f.field.as_deref(), Some("Signature1"));
        crate::cms_sig::verify(&f.contents, &signed_digest(&signed, f.byte_range).unwrap()).unwrap();

        // One changed byte inside the signed part must break the signature.
        let mut bad = signed.clone();
        let i = bad.windows(5).position(|w| w == b"Hello").unwrap();
        bad[i] = b'J';
        let f2 = &find_signatures(&bad).unwrap()[0];
        assert!(crate::cms_sig::verify(&f2.contents, &signed_digest(&bad, f2.byte_range).unwrap()).is_err());

        // A second signature keeps the first one valid for its revision.
        let twice = sign(&signed, &opt, |d| crate::cms_sig::sign(d, &key, &cert)).unwrap();
        let both = find_signatures(&twice).unwrap();
        assert_eq!(both.len(), 2);
        assert_eq!(both[1].field.as_deref(), Some("Signature2"));
        for f in &both { crate::cms_sig::verify(&f.contents, &signed_digest(&twice, f.byte_range).unwrap()).unwrap(); }
    }
}
