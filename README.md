# 🛡️ DigitalFootprint Defender

**Public exposure monitoring from your terminal.** A defensive security tool that helps you find leaked passwords, breached email accounts, weak domain settings and sensitive data in files before someone else does.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![Dependencies](https://img.shields.io/badge/Dependencies-none-brightgreen)
![Purpose](https://img.shields.io/badge/Use-Defensive%20only-red)

> ⚠️ Use this tool only on your **own** email, passwords, domains and files, or where you have explicit permission.

---

## ✨ Features

| # | Menu option | What it does |
|---|-------------|--------------|
| 1 | Check password exposure | Looks up your password in Have I Been Pwned's Pwned Passwords and flags passwords shorter than 12 characters |
| 2 | Check email breaches | Lists known breaches for your email and the data types exposed (needs an HIBP API key) |
| 3 | Scan my domain | Checks SPF, DMARC, public subdomains and website security headers |
| 4 | Scan files/photos before publishing | Finds secrets, personal data and GPS location in photos |
| 5 | Monitor my domain continuously | Repeats the domain scan at an interval you choose (minimum 1 hour) |
| 6 | Export HTML report | Saves the current session's findings as an HTML file |

Findings are rated **HIGH**, **MEDIUM**, **LOW** or **OK**, most come with a suggested fix, and results that are new since the previous scan are marked **(NEW)**.

---

## 📋 Requirements

- Python **3.8 or newer**
- Internet connection (for options 1, 2, 3 and 5)
- No third-party packages required
- *Optional:* [Pillow](https://pypi.org/project/pillow/) to check photos for GPS data
- *Optional:* a [Have I Been Pwned API key](https://haveibeenpwned.com/API/Key) (paid) for email breach checks

---

## 🚀 Installation

```bash
git clone https://github.com/<your-username>/DigitalFootprint-Defender.git
cd DigitalFootprint-Defender

# Optional: enables photo GPS checks
pip install pillow
```

## ▶️ Usage

```bash
python digital_footprint_defender.py
```

On Linux or macOS you may need `python3` instead of `python`.

```
  [1] Check password exposure
  [2] Check email breaches
  [3] Scan my domain
  [4] Scan files/photos before publishing
  [5] Monitor my domain continuously
  [6] Export HTML report
  [0] Exit
```

### Setting the HIBP API key

If the key is not set, the tool asks for it and keeps it in memory only.

```bash
# Linux / macOS
export HIBP_API_KEY="your-api-key"

# Windows PowerShell
$env:HIBP_API_KEY="your-api-key"
```

### Verifying domain ownership

Domain scanning and monitoring work only after you prove you control the domain:

1. Choose option **3** and enter your domain.
2. The tool shows a token such as `dfd-verify=xxxxxxxxxxxxxxxxxxxxxxxx`.
3. Add it as a **DNS TXT record** on that domain.
4. Wait a few minutes, then run the option again.

Monitoring (option 5) runs only while the program stays open. Press `Ctrl+C` to stop it.

---

## 🔍 What the file scanner detects

| Severity | Detection |
|----------|-----------|
| HIGH | Private keys, AWS access keys, GitHub tokens, Google API keys, hard-coded passwords |
| HIGH | CNIC numbers (Pakistan national ID format) |
| HIGH | GPS location stored in photos |
| MEDIUM | Pakistani mobile numbers |
| LOW | Email addresses |

**Text files:** `.txt .md .csv .json .xml .html .htm .js .py .php .env .ini .cfg .conf .yml .yaml .sql .log .vcf`

**Photos:** `.jpg .jpeg .png .webp .tif .tiff`

---

## 🔐 Privacy

- **Passwords** are typed hidden and never saved. Only the first 5 characters of the SHA-1 hash are sent ([k-anonymity](https://haveibeenpwned.com/API/v3#PwnedPasswords)).
- **File scanning** happens locally. Matched secrets are never printed or saved.
- **Scan history** is stored in `~/.footprint_defender/state.json`. It can include your email address, domain names, file paths and your domain verification secret.
- **HTML reports** are saved in the current folder and may contain sensitive details. Do not commit or share them carelessly.

### External services used

| Service | Used for | Data sent |
|---------|----------|-----------|
| `api.pwnedpasswords.com` | Password check | First 5 characters of the password hash |
| `haveibeenpwned.com` | Email breach check | Email address and your API key |
| `dns.google` | Ownership, SPF and DMARC checks | Domain name |
| `crt.sh` | Public subdomain discovery | Domain name |
| Your own website | Security header check | A normal HTTPS request |

Suggested `.gitignore` entry:

```gitignore
footprint_report_*.html
```

---

## ⚠️ Limitations

- A clean result does not guarantee you are safe. It only means these checks found nothing.
- Pattern matching can produce false positives and can miss secrets.
- Only the first match of each type is reported per file.
- Text files larger than 5 MB, unsupported file types and `.git` folders are not scanned.
- `crt.sh` is often busy. If a source fails during a domain scan, that check is skipped.

---

## 🤝 Contributing

Issues and pull requests are welcome. Please keep contributions strictly defensive.

## 📜 Disclaimer

This software is provided for educational and defensive purposes, without any warranty. You are responsible for how you use it and for complying with applicable laws. The author is not liable for any misuse or damage.

## 👤 Author

**Mr Sabaz Ali Khan**, Cyber Security Engineer
