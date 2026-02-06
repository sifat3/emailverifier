# verifier/services.py

import csv
import re
from datetime import datetime
from uuid import uuid4

from django.conf import settings

# ---------------- CONFIG ----------------
PUBLIC_DNS = ["1.1.1.1", "8.8.8.8"]
DNS_TIMEOUT = 3
DNS_LIFETIME = 5

# Turn ISP-specific heuristics ON/OFF
ENABLE_ISP_HEURISTICS = True

# Heuristic strictness (tune these)
GMAIL_LOCAL_MAX_LEN = 35           # tools often flag very long random locals
GMAIL_DIGIT_RATIO_MAX = 0.45
GMAIL_MIN_LEN_RISKY = 6
GMAIL_VOWEL_RATIO_MIN = 0.25
# ---------------------------------------


# Practical email regex (RFC-ish but realistic)
EMAIL_REGEX = re.compile(
    r"^(?=.{1,254}$)(?=.{1,64}@)[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+"
    r"@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,63}$"
)


def normalize_email(s: str) -> str:
    return (s or "").strip()


def detect_email_column(headers):
    """Try to find a likely email column from CSV headers."""
    if not headers:
        return None

    preferred = ["email", "emails", "email_address", "emailaddress", "e-mail", "mail"]
    header_map = {h.lower().strip(): h for h in headers}

    for p in preferred:
        if p in header_map:
            return header_map[p]

    for h in headers:
        if "email" in h.lower():
            return h

    return None


def validate_syntax(email: str):
    """
    RFC-ish syntax validation.
    Returns (True, "syntax_ok") or (False, <reason>)
    """
    if not email:
        return False, "empty"
    if " " in email:
        return False, "contains_space"
    if not EMAIL_REGEX.match(email):
        return False, "syntax_invalid"
    return True, "syntax_ok"


def _dns_resolve_any(resolver, domain: str, record_type: str):
    """
    dnspython compatibility:
    - newer: resolver.resolve(...)
    - older: resolver.query(...)
    """
    if hasattr(resolver, "resolve"):
        return resolver.resolve(domain, record_type)
    return resolver.query(domain, record_type)


def domain_mx_check(domain: str):
    """
    Returns:
      (True,  "mx_ok")
      (False, "no_mx_record")
      (None,  "dns_lookup_failed")  # blocked/timeout/etc => unknown
    """
    try:
        import dns.resolver
    except ImportError:
        return None, "dnspython_not_installed"

    resolver = dns.resolver.Resolver()
    resolver.nameservers = PUBLIC_DNS
    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_LIFETIME

    try:
        answers = _dns_resolve_any(resolver, domain, "MX")
        if answers:
            return True, "mx_ok"
        return False, "no_mx_record"
    except Exception as e:
        msg = str(e).lower()
        if "nxdomain" in msg or "no answer" in msg or "noanswer" in msg:
            return False, "no_mx_record"
        return None, "dns_lookup_failed"


# ---------------- ISP-SPECIFIC HEURISTICS ----------------

def gmail_isp_syntax_failure(email: str):
    """
    Industry-style Gmail heuristics that some online verifiers call:
      IspSpecificSyntaxFailure
    This is NOT official Gmail policy; it's heuristic.

    Returns:
      (True,  "gmail_ok")  -> pass
      (False, "IspSpecificSyntaxFailure") -> fail
      (None,  "not_gmail") -> not applicable
    """
    local, domain = email.split("@", 1)
    domain = domain.lower()

    if domain not in ("gmail.com", "googlemail.com"):
        return None, "not_gmail"

    # Extremely long local parts get flagged by many tools (heuristic)
    if len(local) > GMAIL_LOCAL_MAX_LEN:
        return False, "IspSpecificSyntaxFailure"

    # Too many digits is commonly flagged
    digit_ratio = sum(c.isdigit() for c in local) / max(1, len(local))
    if digit_ratio > GMAIL_DIGIT_RATIO_MAX:
        return False, "IspSpecificSyntaxFailure"

    # Obvious repeated character spam patterns (e.g. aaaa, 1111)
    for ch in set(local):
        if ch * 4 in local:
            return False, "IspSpecificSyntaxFailure"

    return True, "gmail_ok"


def gmail_mailbox_does_not_exist_heuristic(email: str):
    """
    Many online tools claim 'MailboxDoesNotExist' for Gmail-like addresses.
    In reality, this is probabilistic (heuristic).

    Returns:
      (True,  "likely_exists")         -> pass
      (False, "MailboxDoesNotExist")   -> classify undeliverable (heuristic)
      (None,  "not_gmail")             -> not applicable
    """
    local, domain = email.split("@", 1)
    domain = domain.lower()

    if domain not in ("gmail.com", "googlemail.com"):
        return None, "not_gmail"

    # Too short + random-looking is considered high risk
    if len(local) < GMAIL_MIN_LEN_RISKY:
        return False, "MailboxDoesNotExist"

    # Vowel ratio: random strings often have low vowels
    vowels = sum(1 for c in local.lower() if c in "aeiou")
    vowel_ratio = vowels / max(1, len(local))
    if vowel_ratio < GMAIL_VOWEL_RATIO_MIN:
        return False, "MailboxDoesNotExist"

    # Digit heavy also increases risk
    digit_ratio = sum(c.isdigit() for c in local) / max(1, len(local))
    if digit_ratio > 0.40:
        return False, "MailboxDoesNotExist"

    return True, "likely_exists"


# ---------------- FILE HELPERS ----------------

def save_uploaded_file(django_file) -> str:
    """
    Saves uploaded file into UPLOAD_DIR and returns absolute path.
    """
    file_id = uuid4().hex
    safe_name = f"{file_id}-{django_file.name}"
    path = settings.UPLOAD_DIR / safe_name

    with open(path, "wb") as out:
        for chunk in django_file.chunks():
            out.write(chunk)

    return str(path)


# ---------------- MAIN VERIFIER ----------------

def verify_csv(uploaded_csv_path: str, email_col: str | None = None):
    """
    Reads uploaded CSV and writes output into OUTPUT_DIR.

    Output:
      Verified-YYYY-MM-DD-HH-MM-SS.csv   (DATE + TIME)

    Output columns:
      Email, Classification, Status, StatusCode

    Classification:
      Deliverable      -> syntax ok + MX ok and no heuristic fail
      Undeliverable    -> syntax invalid OR no MX OR heuristic says mailbox doesn't exist
      Unknown          -> dns lookup failed (can't verify)
      Risky            -> reserved for future (catch-all etc.)

    StatusCode examples:
      - SyntaxInvalid
      - NoMxRecord
      - DnsLookupFailed
      - IspSpecificSyntaxFailure
      - MailboxDoesNotExist
      - DomainMxOk

    Returns:
      {
        "summary": {"Deliverable": x, "Undeliverable": y, "Unknown": z, "Risky": r},
        "totals":  {"Total": n, "Valid": x, "Invalid": y, "Unknown": z},
        "output_filename": "Verified-....csv"
      }
    """
    # ✅ Filename with DATE + TIME
    timestamp = datetime.now().strftime("%Y-%m-%d-%H-%M-%S")
    out_name = f"Verified-{timestamp}.csv"
    out_path = settings.OUTPUT_DIR / out_name

    results = []
    summary = {"Deliverable": 0, "Undeliverable": 0, "Unknown": 0, "Risky": 0}

    total_rows = 0

    with open(uploaded_csv_path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError("CSV has no header row.")

        chosen_col = (email_col or "").strip() or detect_email_column(reader.fieldnames)
        if not chosen_col:
            raise ValueError(f"Could not detect email column. Found: {reader.fieldnames}")

        for row in reader:
            total_rows += 1
            email = normalize_email(row.get(chosen_col, ""))

            # 1) Syntax
            ok, _ = validate_syntax(email)
            if not ok:
                classification = "Undeliverable"
                status = "Invalid email format"
                status_code = "SyntaxInvalid"

                results.append({
                    "Email": email,
                    "Classification": classification,
                    "Status": status,
                    "StatusCode": status_code
                })
                summary[classification] += 1
                continue

            domain = email.split("@", 1)[1].lower()

            # 2) ISP-specific heuristics (optional)
            if ENABLE_ISP_HEURISTICS:
                isp_ok, isp_code = gmail_isp_syntax_failure(email)
                if isp_ok is False:
                    classification = "Undeliverable"
                    status = "Invalid email format (provider-specific)"
                    status_code = "IspSpecificSyntaxFailure"

                    results.append({
                        "Email": email,
                        "Classification": classification,
                        "Status": status,
                        "StatusCode": status_code
                    })
                    summary[classification] += 1
                    continue

            # 3) MX check (domain deliverability)
            mx_ok, _mx_reason = domain_mx_check(domain)
            if mx_ok is None:
                classification = "Unknown"
                status = "DNS lookup failed"
                status_code = "DnsLookupFailed"

                results.append({
                    "Email": email,
                    "Classification": classification,
                    "Status": status,
                    "StatusCode": status_code
                })
                summary[classification] += 1
                continue

            if mx_ok is False:
                classification = "Undeliverable"
                status = "Domain does not accept email"
                status_code = "NoMxRecord"

                results.append({
                    "Email": email,
                    "Classification": classification,
                    "Status": status,
                    "StatusCode": status_code
                })
                summary[classification] += 1
                continue

            # 4) Mailbox existence heuristic (optional; Gmail)
            if ENABLE_ISP_HEURISTICS:
                ex_ok, ex_code = gmail_mailbox_does_not_exist_heuristic(email)
                if ex_ok is False:
                    classification = "Undeliverable"
                    status = "Invalid email address: mailbox does not exist (heuristic)"
                    status_code = "MailboxDoesNotExist"

                    results.append({
                        "Email": email,
                        "Classification": classification,
                        "Status": status,
                        "StatusCode": status_code
                    })
                    summary[classification] += 1
                    continue

            # 5) Deliverable (domain-level)
            classification = "Deliverable"
            status = "Domain accepts email (MX ok)"
            status_code = "DomainMxOk"

            results.append({
                "Email": email,
                "Classification": classification,
                "Status": status,
                "StatusCode": status_code
            })
            summary[classification] += 1

    # ✅ Write output
    with open(out_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Email", "Classification", "Status", "StatusCode"]
        )
        writer.writeheader()
        writer.writerows(results)

    # ✅ Totals (what you asked: valid/invalid + total)
    totals = {
        "Total": total_rows,
        "Valid": summary["Deliverable"],
        "Invalid": summary["Undeliverable"],
        "Unknown": summary["Unknown"],
    }

    return {
        "summary": summary,
        "totals": totals,
        "output_filename": out_name,
    }
