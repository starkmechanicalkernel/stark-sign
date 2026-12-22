**Stark Sign** — sign PDFs with your own key, and check signed PDFs. By [StarkMK](https://starkmk.com).

Install on macOS or Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/starkmechanicalkernel/stark-sign/main/install.sh | sh
```

On Windows, download `stark-sign-x86_64-pc-windows-msvc.zip` below and put `stark-sign.exe` somewhere on your PATH.

Then: `stark-sign keygen --name "Your Name"`, `stark-sign sign contract.pdf`, `stark-sign verify contract-signed.pdf`.

**Security fix in 1.0.1, please update:** `verify` in 1.0.0 did not look at the unused room kept for the signature inside the file. Someone could hide content there, and the file was still shown as valid. Now such a file is refused. Signatures you have made are still good. Check important files from others again with this version.

Every download is listed with its SHA-256 checksum in `SHA256SUMS.txt`; the installer checks it for you.
