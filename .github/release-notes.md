**Stark Sign** — sign PDFs with your own key, and check signed PDFs. By [StarkMK](https://starkmk.com).

Install on macOS or Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/starkmechanicalkernel/stark-sign/main/install.sh | sh
```

On Windows, download `stark-sign-x86_64-pc-windows-msvc.zip` below and put `stark-sign.exe` somewhere on your PATH.

Then: `stark-sign keygen --name "Your Name"`, `stark-sign sign contract.pdf`, `stark-sign verify contract-signed.pdf`.

Every download is listed with its SHA-256 checksum in `SHA256SUMS.txt`; the installer checks it for you.
