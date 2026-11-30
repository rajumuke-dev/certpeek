# 🔐 certpeek

[![CI](https://github.com/rajumuke-dev/certpeek/actions/workflows/ci.yml/badge.svg)](https://github.com/rajumuke-dev/certpeek/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/rajumuke-dev/certpeek?style=social)](https://github.com/rajumuke-dev/certpeek/stargazers)

A small Rust command-line tool that inspects X.509 certificates and **fails when any are expired, not yet valid, or about to expire**. Use it in CI or cron jobs to catch certificate outages early.

![certpeek checking github.com's live certificate, then failing on one that expires in 7 days](docs/demo.gif)

## ✨ Features

- Reads PEM files (including full chains), DER files, or stdin
- Shows subject, issuer, validity, SANs (Subject Alternative Names), key type, CA flag, serial and SHA-256 fingerprint
- Recognises RSA, ECDSA (P-256/384/521), Ed25519/Ed448 and post-quantum ML-DSA (Module-Lattice Digital Signature Algorithm) and ML-KEM (Module-Lattice Key Encapsulation Mechanism) keys
- `--json` output for scripts
- Exit codes that are easy to use in CI

## 📦 Install

```sh
cargo install --git https://github.com/rajumuke-dev/certpeek
```

## 🚀 Usage

```sh
certpeek cert.pem chain.pem          # check files
certpeek --warn-days 14 cert.pem     # warn 14 days before expiry (default 30)
certpeek --json cert.pem             # JSON output
openssl s_client -connect github.com:443 -servername github.com -showcerts </dev/null 2>/dev/null | certpeek
```

Example output for a live chain:

```text
-: OK (59 days left)
  subject:  CN=github.com
  issuer:   C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication CA DV E36
  valid:    Oct 30 00:00:00 2026 +00:00 -> Jan 27 23:59:59 2027 +00:00
  key:      ECDSA P-256
  ca:       no
  sans:     DNS:github.com, DNS:www.github.com
  serial:   3e:1d:60:26:b4:b0:ae:a2:79:dc:a2:ef:bb:ce:d8:2b
  sha256:   7D:C4:D8:5C:F1:E3:10:97:12:25:BC:9A:92:57:67:90:43:A2:43:D7:0A:3C:C2:A9:1C:C5:D3:89:89:2C:27:76
```

## 🚦 Exit codes

| Code | Meaning |
|------|---------|
| 0 | All certificates are valid and not expiring soon |
| 1 | At least one certificate is expired, not yet valid, or expiring within `--warn-days` |
| 2 | Input could not be read or parsed |

## 🛠️ Development

```sh
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

## ⭐ Star History

[![Star History Chart](https://api.star-history.com/svg?repos=rajumuke-dev/certpeek&type=Date)](https://star-history.com/#rajumuke-dev/certpeek&Date)

## 📄 License

[MIT](LICENSE)
