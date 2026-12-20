# Stark Sign

**Sign PDFs with your own key, and check signed PDFs.** Real PDF signatures, the kind Adobe Acrobat Reader shows in its Signatures panel and that break if anyone changes the file. No account, no subscription, no cloud: your key never leaves your computer.

By [Stark Mechanical Kernel (StarkMK)](https://starkmk.com). Free and open source under the Apache License 2.0.

```text
$ stark-sign sign contract.pdf --reason "Approved" --location "Oslo"
Signed by Ada Lovelace → contract-signed.pdf

$ stark-sign verify contract-signed.pdf
  Signature 1 of 1 — VALID
    Signed by    Ada Lovelace
    Signed at    2026-12-20T15:19:38Z
    Reason       Approved
    Covers       the whole document
    Fingerprint  3A:A9:8B:C4:…:5D:DC
```

## Install

macOS and Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/starkmechanicalkernel/stark-sign/main/install.sh | sh
```

Windows: download the `.zip` for Windows from the [latest release](https://github.com/starkmechanicalkernel/stark-sign/releases/latest) and put `stark-sign.exe` on your PATH.

## Quick start

**1. Create your signing key** (once):

```sh
stark-sign keygen --name "Ada Lovelace" --email ada@example.com --org "Example AS"
```

You choose a passphrase that protects the key. Stark Sign prints your **fingerprint**, a long code that identifies your key.

**2. Sign a PDF:**

```sh
stark-sign sign contract.pdf --reason "Approved" --location "Oslo"
```

The signed copy is saved as `contract-signed.pdf`. Your original file is never changed.

**3. Share your certificate** with the people who will check your signatures:

```sh
stark-sign cert --out ada.pem
```

**4. Check a signed PDF:**

```sh
stark-sign verify contract-signed.pdf --trust ada.pem
```

## Commands

| Command | What it does |
|---|---|
| `stark-sign keygen --name "…"` | Creates your key and certificate. Options: `--email`, `--org`, `--years` (default 5), `--force` to replace an existing key. |
| `stark-sign sign FILE` | Signs a PDF. Options: `--out`, `--reason`, `--location`, `--contact`. |
| `stark-sign verify FILE` | Checks every signature in a PDF. Options: `--trust CERT` to require a specific signer, `--json` for scripts. |
| `stark-sign cert` | Saves your public certificate to share (`--out`, default `my-certificate.pem`). |
| `stark-sign whoami` | Shows your signing identity and fingerprint. |

`verify` exits with **0** when every signature is valid and covers the whole file (and matches `--trust`, if given), **1** when a signature is valid but the file was added to afterwards or the signer isn't the one you trust, and **2** when a signature is invalid or there are none.

For scripts, set `STARK_SIGN_PASSPHRASE` instead of typing the passphrase, and `STARK_SIGN_HOME` to keep the key in another folder.

## How it works

- **The key.** A 3072-bit RSA key and a self-signed certificate with your name. The key is stored encrypted with your passphrase (PKCS #8, AES-256) in your config folder, readable only by you.
- **The signature.** Stark Sign appends the signature to the PDF as an *incremental update*, so every original byte stays as it was. The signature (CMS, SHA-256) covers the whole file except the space that holds the signature itself. Change one byte, and verification fails.
- **Several signers.** Each new signature is added after the previous one. Earlier signatures stay valid for the version they signed, and `verify` tells you that the file was signed again afterwards.
- **Checked independently.** Signed files are tested against [pyHanko](https://github.com/MatthiasValvekens/pyHanko), an independent PDF signature validator, which reports them intact, valid and covering the entire file.

## Trust: what a valid signature means

A valid signature proves the file hasn't changed since it was signed by the holder of that key. It doesn't prove *who* holds the key: anyone can create a key with any name. So, the first time:

1. Get the signer's certificate (`stark-sign cert`) or fingerprint from them directly: in person, by phone or another channel you trust.
2. Check with `--trust their.pem`, or compare the fingerprint `verify` prints.

**In Adobe Acrobat Reader**, a Stark Sign signature shows as signed but with *"validity unknown"* until you trust the certificate once: open the Signatures panel → the signature → *Certificate Details* → *Trust* → *Add to trusted certificates*. After that, documents from that signer show a green check.

Stark Sign certificates are self-signed, so they are not the same as qualified electronic signatures under EU eIDAS or BankID. They're ideal for agreements between people and companies who know each other, internal approvals, and proving a document hasn't been altered.

## Limits

- Signatures are invisible on the page (they appear in the viewer's Signatures panel). A visible signature stamp is planned.
- Password-protected (encrypted) PDFs can't be signed yet.
- `verify` checks RSA / SHA-256 signatures, which covers files signed by Stark Sign and most other tools. Other algorithms are reported as unsupported.
- No trusted timestamp yet: the signing time comes from the signer's computer.

## Credit

If you use or share Stark Sign, keep the NOTICE file. If it's part of your product, we'd love a mention:

> PDF signing by **Stark Sign** from StarkMK — https://starkmk.com

## License

Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the [Apache License, Version 2.0](LICENSE).
