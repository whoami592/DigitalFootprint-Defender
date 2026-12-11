#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DigitalFootprint Defender - Public Exposure Monitoring
Defensive Cyber Security Tool
Coded by Cyber Security Engineer Mr Sabaz Ali Khan

Use it only for your OWN email, passwords, domain and files.
Requires Python 3.8+. No extra packages needed.
Optional: "pip install pillow" to check photos for GPS location.
"""

import getpass
import hashlib
import html
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

BANNER = r"""
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣀⣀⣀⣀⣀⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣤⠶⢛⡉⠉⠀⠀⠀⠉⠉⠛⠲⢤⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⡾⢋⣴⠞⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠻⢦⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⡼⠋⣴⡟⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠻⣆⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⢠⡤⠤⣤⡀⠀⠀⠀⡾⢁⣾⣿⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢢⠘⣷⡀⠀⠀⠀⢀⣶⠶⣄⠀⠀⠀⠀
⠀⠀⠀⠀⢸⡆⢀⣸⡇⠀⠀⢸⠃⣼⣿⣿⢠⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣧⠘⣧⠀⠀⣠⡾⠁⠀⠸⡧⣤⣠⣄
⢀⣠⠤⠶⠿⠃⠀⠙⢿⣄⣠⡟⢠⣿⣿⣿⡜⣆⠀⠀⢸⣿⡶⠖⠒⠒⠻⡇⠀⡀⠀⠀⠀⠀⣿⡇⢹⣆⣠⣿⡷⠀⠀⠀⠙⠀⠀⣿
⢸⣇⠀⢀⣠⣤⣴⣤⣀⣹⠏⣠⣿⣿⣿⣿⣿⣾⣦⡀⢌⠻⣀⠀⠀⣠⠜⣡⠊⠀⠀⠀⣠⣾⡿⠗⠀⠹⣿⠋⠀⢀⣀⠀⠀⢀⣼⠇
⠀⠛⠷⠟⠋⠉⠉⠉⠻⣿⠀⠾⣿⠓⡶⣬⣉⡙⠛⠿⠷⠷⠦⠉⣉⠤⠞⠀⠀⠤⠐⣚⣩⣴⢾⡿⢿⡄⣻⡶⠾⠿⣷⣀⣤⠞⠃⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠹⣆⠀⢻⣤⡇⣿⣿⣿⣿⣶⣶⠶⣶⠶⠶⡶⢲⣶⣶⣿⣿⣿⣷⣱⢸⡇⠊⣠⡿⠀⠀⠀⠀⠉⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠳⣼⡟⠀⣻⣿⣿⣿⣿⣿⣿⡿⣷⡻⣿⣿⣿⣿⣿⣿⣿⣿⠈⢿⣥⠞⠋⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⡃⠀⠀⠉⠛⠛⠛⠛⠙⡟⣰⣿⣷⠘⡿⢿⡿⠿⠿⠟⠋⠀⠀⢘⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⣀⠀⠀⠀⠀⠀⠀⢈⣷⣦⡶⣾⠻⡿⠑⠦⠀⠠⠋⠈⠉⢧⠀⠀⠠⢺⡏⣹⣷⣶⡤⠾⠃⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⡴⠋⠉⠙⠓⣤⡤⠶⠾⠛⣋⠥⣺⣿⡷⡅⠦⢀⡀⠀⠀⠀⠀⢀⣀⡤⠲⡎⣇⣿⣤⡉⠛⢦⣄⡀⠀⠀⠀⢀⣀⠀⠀⠀⠀⠀
⠀⢸⡇⠀⣀⡀⠉⠀⠀⢀⡤⢊⣵⠞⢡⡞⠉⢸⣧⢈⠁⠹⠁⢹⠁⢹⠁⣡⣰⢻⠉⠙⣿⠿⣦⡀⠈⠙⠷⣖⠛⠛⠛⠛⠷⣦⠀⠀
⠀⠀⠙⠓⠾⣿⡆⠀⠀⠎⣸⠟⠁⢰⡏⠀⠀⠘⠻⣏⡷⠤⡤⢤⠤⢴⠒⣏⠿⠋⠃⠀⠈⣷⠈⢻⣇⡀⠀⠀⠉⠀⠀⢀⡼⠋⠀⠀
⠀⠀⠀⠀⠀⣼⠁⠠⠚⢠⡿⠀⠀⠈⠛⠲⣤⣀⠀⠀⠙⠒⠣⠸⠂⠛⠚⠀⠀⠀⢀⣴⠿⠋⠀⠀⢻⠉⠀⢴⣶⠗⠶⠞⠁⠀⠀⠀
⠀⠀⠀⠀⠀⠻⣦⣤⡴⠟⠁⠀⠀⠀⠀⠀⠸⣿⡇⠀⣀⣤⣶⣶⣾⣯⡁⠀⣠⣶⠟⠀⠀⠀⠀⠀⠈⠷⣤⣨⡏⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠻⠿⠿⠟⠋⠀⠀⠈⠛⠿⠿⠿⠃⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠐⠂⠒⠒⠒⠒⠶⠆⠀⠀⠀⠀⠀⠀⠒⠒⠒⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
"""

TITLE = """  DigitalFootprint Defender  |  Public Exposure Monitoring
  Coded by Cyber Security Engineer Mr Sabaz Ali Khan
  Defensive use only - check what belongs to YOU
"""

APP_DIR = Path.home() / ".footprint_defender"
STATE_FILE = APP_DIR / "state.json"
USER_AGENT = "DigitalFootprintDefender/1.0"

COLORS = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[96m",
          "OK": "\033[92m", "END": "\033[0m"}

SESSION = []  # findings collected for the HTML report


# ---------------------------------------------------------------- helpers
class SourceError(Exception):
    """A data source could not be reached or gave an unusable answer."""


def finding(severity, key, message, advice=""):
    return {"severity": severity, "key": key, "message": message, "advice": advice}


def paint(text, level):
    if not sys.stdout.isatty():
        return text
    return COLORS.get(level, "") + text + COLORS["END"]


def http_get(url, headers=None, timeout=30):
    """Return (status, body). HTTP error codes are returned, network errors raise."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, ""
    except (urllib.error.URLError, OSError) as error:
        raise SourceError(f"Network error: {getattr(error, 'reason', error)}")


def load_state():
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        print(paint("Warning: state file is damaged, starting fresh.", "MEDIUM"))
        return {}


def save_state(state):
    APP_DIR.mkdir(parents=True, exist_ok=True)
    temp = STATE_FILE.with_suffix(".tmp")
    temp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    try:
        os.chmod(temp, 0o600)
    except OSError:
        pass
    os.replace(temp, STATE_FILE)


def report_findings(title, findings, track=True):
    """Print results and mark anything that is new since the last scan."""
    print(f"\n=== {title} ===")
    previous = None
    if track:
        state = load_state()
        history = state.setdefault("history", {})
        previous = history.get(title)
        history[title] = sorted(f["key"] for f in findings)
        save_state(state)

    if not findings:
        print(paint("[OK] No exposure found by this check.", "OK"))
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "OK": 3}
    for item in sorted(findings, key=lambda f: order[f["severity"]]):
        new = previous is not None and item["key"] not in previous and item["severity"] != "OK"
        tag = " (NEW)" if new else ""
        print(paint(f"[{item['severity']}]{tag} {item['message']}", item["severity"]))
        if item["advice"]:
            print(f"      Fix: {item['advice']}")
    if previous is not None:
        gone = set(previous) - {f["key"] for f in findings}
        if gone:
            print(f"{len(gone)} earlier finding(s) no longer seen.")
    SESSION.append((title, datetime.now().strftime("%Y-%m-%d %H:%M"), findings))


# ---------------------------------------------------------------- 1. password
def pwned_count(password):
    """k-anonymity: only the first 5 characters of the SHA-1 hash are sent."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    status, body = http_get(f"https://api.pwnedpasswords.com/range/{prefix}",
                            {"Add-Padding": "true"})
    if status != 200:
        raise SourceError(f"Pwned Passwords returned HTTP {status}")
    for line in body.splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip() == suffix:
            return int(count)
    return 0


def check_password():
    password = getpass.getpass("Enter YOUR password (hidden, never saved): ")
    if not password:
        print("Nothing entered.")
        return
    results = []
    count = pwned_count(password)
    if count:
        results.append(finding("HIGH", "leaked", f"Password appears {count:,} times in known leaks.",
                               "Change it everywhere it is used and turn on 2FA."))
    else:
        results.append(finding("OK", "not-leaked", "Not found in the Pwned Passwords list."))
    if len(password) < 12:
        results.append(finding("MEDIUM", "short", "Password is shorter than 12 characters.",
                               "Use a long passphrase from a password manager."))
    report_findings("Password exposure", results, track=False)


# ---------------------------------------------------------------- 2. email
def email_breaches(email, api_key):
    url = ("https://haveibeenpwned.com/api/v3/breachedaccount/"
           + urllib.parse.quote(email) + "?truncateResponse=false")
    status, body = http_get(url, {"hibp-api-key": api_key})
    if status == 404:
        return []
    if status == 401:
        raise SourceError("HIBP rejected the API key.")
    if status == 429:
        raise SourceError("HIBP rate limit reached. Wait a minute and try again.")
    if status != 200:
        raise SourceError(f"HIBP returned HTTP {status}")
    results = []
    for breach in json.loads(body):
        data = breach.get("DataClasses", [])
        severity = "HIGH" if "Passwords" in data else "MEDIUM"
        results.append(finding(
            severity, breach["Name"],
            f"{breach['Name']} ({breach.get('BreachDate', '?')}) exposed: {', '.join(data)}",
            "Change that account's password, enable 2FA, watch for phishing."))
    return results


def check_email(email=None):
    api_key = os.environ.get("HIBP_API_KEY", "").strip()
    if not api_key:
        print("This check needs a Have I Been Pwned API key (paid service):")
        print("https://haveibeenpwned.com/API/Key")
        api_key = getpass.getpass("API key (Enter to cancel): ").strip()
        if not api_key:
            return
        os.environ["HIBP_API_KEY"] = api_key  # kept in memory only
    email = email or input("YOUR email address: ").strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        print("That does not look like an email address.")
        return
    if input("Is this your own email, or do you have permission? (yes/no): ").strip().lower() != "yes":
        print("Cancelled.")
        return
    report_findings(f"Email breaches: {email}", email_breaches(email, api_key))


# ---------------------------------------------------------------- 3. domain
def dns_lookup(name, record_type):
    query = urllib.parse.urlencode({"name": name, "type": record_type})
    status, body = http_get(f"https://dns.google/resolve?{query}")
    if status != 200:
        raise SourceError(f"DNS service returned HTTP {status}")
    data = json.loads(body)
    if data.get("Status") not in (0, 3):  # 0 = success, 3 = name does not exist
        raise SourceError(f"DNS lookup failed for {name}")
    wanted = {"A": 1, "MX": 15, "TXT": 16}[record_type]
    values = [a["data"] for a in data.get("Answer", []) if a.get("type") == wanted]
    if record_type == "TXT":
        values = [v.replace('" "', "").strip('"') for v in values]
    return values


def verification_token(domain):
    state = load_state()
    secret = state.get("secret")
    if not secret:
        secret = state["secret"] = secrets.token_hex(16)
        save_state(state)
    return "dfd-verify=" + hashlib.sha256(f"{secret}:{domain}".encode()).hexdigest()[:24]


def ownership_verified(domain):
    return verification_token(domain) in dns_lookup(domain, "TXT")


def email_security(domain):
    results = []
    spf = [r for r in dns_lookup(domain, "TXT") if r.lower().startswith("v=spf1")]
    if not spf:
        results.append(finding("MEDIUM", "spf-missing", "No SPF record. Others can spoof your email.",
                               'Add a TXT record, e.g. "v=spf1 include:<your-mail-provider> -all"'))
    elif len(spf) > 1:
        results.append(finding("MEDIUM", "spf-multiple", "More than one SPF record (invalid).",
                               "Merge them into a single record."))
    elif "+all" in spf[0]:
        results.append(finding("HIGH", "spf-open", "SPF ends in +all: anyone may send as you.",
                               "Replace +all with -all or ~all."))

    dmarc = [r for r in dns_lookup(f"_dmarc.{domain}", "TXT") if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        results.append(finding("MEDIUM", "dmarc-missing", "No DMARC record.",
                               f"Add TXT at _dmarc.{domain}: v=DMARC1; p=quarantine"))
    elif re.search(r"(^|;)\s*p\s*=\s*none", dmarc[0], re.I):
        results.append(finding("LOW", "dmarc-none", "DMARC policy is p=none (monitoring only).",
                               "Move to p=quarantine or p=reject after reviewing reports."))
    return results


def certificate_names(domain):
    """Subdomains visible to everyone in Certificate Transparency logs."""
    status, body = http_get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=60)
    if status != 200:
        raise SourceError(f"crt.sh returned HTTP {status} (it is often busy, try later)")
    try:
        rows = json.loads(body)
    except ValueError:
        raise SourceError("crt.sh sent an unreadable reply, try later.")
    names = set()
    for row in rows:
        for name in row.get("name_value", "").lower().split("\n"):
            name = name.strip().lstrip("*.")
            if name.endswith("." + domain):
                names.add(name)
    return sorted(names)


def website_headers(domain):
    request = urllib.request.Request(f"https://{domain}", headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            headers = response.headers
    except urllib.error.HTTPError as error:
        headers = error.headers
    except (urllib.error.URLError, OSError) as error:
        raise SourceError(f"Could not open https://{domain}: {getattr(error, 'reason', error)}")
    results = []
    for header, advice in (
            ("Strict-Transport-Security", "Force HTTPS with HSTS."),
            ("Content-Security-Policy", "Add a CSP to limit injected scripts."),
            ("X-Content-Type-Options", "Set it to nosniff.")):
        if not headers.get(header):
            results.append(finding("LOW", "header-" + header, f"Missing header: {header}", advice))
    server = headers.get("Server", "")
    if re.search(r"\d+\.\d+", server):
        results.append(finding("LOW", "server-version", f"Server version is public: {server}",
                               "Hide version numbers in the web server settings."))
    return results


def subdomain_findings(domain):
    risky = re.compile(r"(^|[.-])(dev|test|staging|admin|vpn|backup|old|internal|db)\d*([.-]|$)")
    results = []
    for name in certificate_names(domain):
        label = name[: -len(domain) - 1]
        if risky.search(label):
            results.append(finding("MEDIUM", name, f"Sensitive-looking subdomain is public: {name}",
                                   "Remove it if unused, or protect it with VPN / login."))
        else:
            results.append(finding("LOW", name, f"Public subdomain: {name}"))
    return results


def scan_domain(domain):
    """Each source is tracked separately so an outage does not erase its history."""
    for label, function in (("Email spoofing protection", email_security),
                            ("Public subdomains", subdomain_findings),
                            ("Website headers", website_headers)):
        try:
            report_findings(f"{label}: {domain}", function(domain))
        except SourceError as error:
            print(paint(f"\n[SKIPPED] {label}: {error}", "MEDIUM"))


def ask_domain():
    domain = input("YOUR domain (example.com): ").strip().lower()
    domain = re.sub(r"^https?://", "", domain).split("/")[0].rstrip(".")
    if not re.fullmatch(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}", domain):
        print("Invalid domain name.")
        return None
    if not ownership_verified(domain):
        print("\nProve you control this domain. Add this DNS TXT record to it:")
        print(f"    {verification_token(domain)}")
        print("Wait a few minutes after saving, then run this option again.")
        return None
    return domain


def check_domain():
    domain = ask_domain()
    if domain:
        scan_domain(domain)


# ---------------------------------------------------------------- 4. files
PATTERNS = [
    ("HIGH", "Private key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    ("HIGH", "AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("HIGH", "GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("HIGH", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("HIGH", "Hard-coded password", re.compile(
        r"(?i)(?:password|passwd|pwd|secret|api_key)[\"']?\s*[:=]\s*[\"'][^\"']{4,}[\"']")),
    ("HIGH", "CNIC number", re.compile(r"\b\d{5}-\d{7}-\d\b")),
    ("MEDIUM", "Phone number", re.compile(r"(?<![\d+])(?:\+92|0092|0)[ -]?3\d{2}[ -]?\d{7}(?!\d)")),
    ("LOW", "Email address", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")),
]
TEXT_TYPES = {".txt", ".md", ".csv", ".json", ".xml", ".html", ".htm", ".js", ".py", ".php",
              ".env", ".ini", ".cfg", ".conf", ".yml", ".yaml", ".sql", ".log", ".vcf"}
PHOTO_TYPES = {".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff"}


def scan_text(path):
    results, seen = [], set()
    with open(path, encoding="utf-8", errors="ignore") as handle:
        for number, line in enumerate(handle, 1):
            for severity, label, pattern in PATTERNS:
                if label not in seen and pattern.search(line):
                    seen.add(label)  # the secret itself is never printed or saved
                    results.append(finding(severity, f"{path}|{label}",
                                           f"{label} in {path} (first at line {number})",
                                           "Remove or mask it before sharing this file."))
    return results


def photo_has_gps(path):
    from PIL import Image
    with Image.open(path) as image:
        return bool(image.getexif().get_ifd(0x8825))


def scan_path(target):
    results, scanned, skipped, no_pillow = [], 0, 0, False
    files = [target] if target.is_file() else (
        p for p in target.rglob("*") if p.is_file() and ".git" not in p.parts)
    for path in files:
        suffix = path.suffix.lower() or path.name.lower()
        try:
            if suffix in TEXT_TYPES and path.stat().st_size <= 5_000_000:
                results += scan_text(path)
            elif suffix in PHOTO_TYPES:
                if photo_has_gps(path):
                    results.append(finding("HIGH", f"{path}|gps", f"GPS location stored in {path}",
                                           "Remove location data before posting this photo."))
            else:
                skipped += 1
                continue
            scanned += 1
        except ImportError:
            no_pillow = True
            skipped += 1
        except Exception as error:  # unreadable or corrupt file: report and continue
            print(f"Could not read {path}: {error}")
            skipped += 1
    print(f"\nChecked {scanned} file(s), skipped {skipped}.")
    if no_pillow:
        print("Photos were NOT checked. Install Pillow: pip install pillow")
    return results


def check_files():
    raw = input("File or folder you plan to publish: ").strip().strip("\"'")
    target = Path(raw).expanduser()
    if not raw or not target.exists():
        print("Path not found.")
        return
    report_findings(f"Files: {target.resolve()}", scan_path(target))


# ---------------------------------------------------------------- monitor / report
def monitor():
    domain = ask_domain()
    if not domain:
        return
    try:
        hours = max(1.0, float(input("Check every how many hours? [24]: ").strip() or 24))
    except ValueError:
        print("Please enter a number.")
        return
    print("Monitoring started. New findings are marked (NEW). Press Ctrl+C to stop.")
    try:
        while True:
            print(f"\n----- Scan at {datetime.now():%Y-%m-%d %H:%M} -----")
            SESSION.clear()
            try:
                if ownership_verified(domain):
                    scan_domain(domain)
                else:
                    print("Verification record not found, scan skipped.")
            except SourceError as error:
                print(f"Scan failed, will retry next time: {error}")
            time.sleep(hours * 3600)
    except KeyboardInterrupt:
        print("\nMonitoring stopped.")


def export_report():
    if not SESSION:
        print("Run at least one check first.")
        return
    esc = html.escape
    parts = ["<!doctype html><meta charset='utf-8'><title>Exposure Report</title>",
             "<style>body{background:#0b0f0c;color:#d7ffe0;font-family:monospace;"
             "max-width:900px;margin:30px auto;padding:0 15px}h1{color:#39ff14}"
             "li{margin:8px 0}.HIGH{color:#ff5555}.MEDIUM{color:#ffcc33}"
             ".LOW{color:#55ddff}.OK{color:#39ff14}</style>",
             "<h1>DigitalFootprint Defender Report</h1>",
             "<p>Coded by Cyber Security Engineer Mr Sabaz Ali Khan</p>"]
    for title, when, findings in SESSION:
        parts.append(f"<h2>{esc(title)}</h2><p>{when}</p><ul>")
        if not findings:
            parts.append("<li class='OK'>No exposure found by this check.</li>")
        for item in findings:
            parts.append(f"<li class='{item['severity']}'>[{item['severity']}] "
                         f"{esc(item['message'])}<br>{esc(item['advice'])}</li>")
        parts.append("</ul>")
    name = Path(f"footprint_report_{datetime.now():%Y%m%d_%H%M%S}.html")
    name.write_text("\n".join(parts), encoding="utf-8")
    print(f"Report saved: {name.resolve()}")


# ---------------------------------------------------------------- main
MENU = {"1": ("Check password exposure", check_password),
        "2": ("Check email breaches", check_email),
        "3": ("Scan my domain", check_domain),
        "4": ("Scan files/photos before publishing", check_files),
        "5": ("Monitor my domain continuously", monitor),
        "6": ("Export HTML report", export_report)}


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if os.name == "nt":
        os.system("")  # enables ANSI colours on Windows
    print(paint(BANNER, "OK"))
    print(paint(TITLE, "LOW"))
    while True:
        print()
        for key, (label, _) in MENU.items():
            print(f"  [{key}] {label}")
        print("  [0] Exit")
        try:
            choice = input("\nSelect: ").strip()
            if choice == "0":
                break
            if choice in MENU:
                MENU[choice][1]()
            else:
                print("Invalid choice.")
        except SourceError as error:
            print(paint(f"Error: {error}", "HIGH"))
        except OSError as error:
            print(paint(f"File error: {error}", "HIGH"))
        except (KeyboardInterrupt, EOFError):
            print()
            break
    print("Stay safe!")


if __name__ == "__main__":
    main()
