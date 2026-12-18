import re
from urllib.parse import urlparse

FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "yahoo.in", "outlook.com", "hotmail.com",
    "proton.me", "protonmail.com", "icloud.com", "rediffmail.com", "aol.com",
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy",
    "cutt.ly", "is.gd", "buff.ly", "t.me", "wa.me",
}

PAYMENT_PATTERNS = [
    r"\b(registration|enrollment|onboarding|processing|verification|refundable)\s+(fee|fees|charge|charges|deposit)\b",
    r"\b(security\s+deposit|training\s+kit|laptop\s+deposit|caution\s+deposit)\b",
    r"\b(pay|send|transfer|remit)\s+(rs\.?|inr|₹|\$|usd)?\s*\d+[\d,]*\b",
    r"\b(upi|gpay|phonepe|paytm|qr\s*code|neft|rtgs)\b.{0,40}\b(pay|fee|deposit|confirm|seat)\b",
]

URGENCY_PATTERNS = [
    r"\b(within\s+\d+\s+(hours?|hrs?|minutes?|mins?)|today\s+only|last\s+chance|expires?\s+(today|soon))\b",
    r"\b(limited\s+(seats?|slots?|positions?)|confirm\s+(now|immediately)|urgent\s+(action|response|reply))\b",
    r"\b(act\s+fast|don'?t\s+miss\s+out|final\s+reminder)\b",
]

SENSITIVE_DATA_PATTERNS = [
    r"\b(aadhaar|aadhar|uidai)\b",
    r"\b(pan\s*(card|number)?|permanent\s+account\s+number)\b",
    r"\b(otp|one[-\s]?time\s+password|cvv|pin|password)\b",
    r"\b(bank\s+(account|details|passbook)|ifsc|debit\s+card|credit\s+card|cancelled\s+cheque)\b",
]

NO_INTERVIEW_SALARY_PATTERNS = [
    r"\b(no\s+interview|direct\s+selection|instant\s+offer|guaranteed\s+placement)\b",
    r"\b(stipend|salary|ctc|package)\s*(of|:)?\s*(₹|rs\.?|inr|\$|usd)?\s*(80,000|90,000|1,00,000|1\.5\s*lakh|2\s*lakh|10\s*lpa|12\s*lpa|15\s*lpa|20\s*lpa|\d{6,})\b",
    r"\b(work\s+from\s+home|earn)\s+.{0,25}\b(daily|weekly)\b",
]

URL_REGEX = re.compile(r"https?://[^\s<>\"\')]+", re.IGNORECASE)
EMAIL_REGEX = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def _extract_domains(text: str, sender_email: str) -> list[str]:
    domains = []
    if sender_email and "@" in sender_email:
        domain = sender_email.split("@", 1)[1].strip().lower()
        domains.append(domain)
    for m in EMAIL_REGEX.findall(text):
        domains.append(m.lower())
    return domains


def _looks_like_brand_spoof(domain: str) -> bool:
    brand_roots = ["google", "microsoft", "amazon", "meta", "apple", "ibm", "tcs", "infosys", "wipro", "accenture"]
    for brand in brand_roots:
        if brand in domain and not (domain == f"{brand}.com" or domain.endswith(f".{brand}.com")):
            return True
    if any(ch.isdigit() for ch in domain.split(".")[0]) and len(domain.split(".")[0]) > 6:
        return True
    return False


def analyze_offer(offer_text: str, sender_email: str = "", title: str = "") -> dict:
    text = (offer_text or "").strip()
    lower = text.lower()
    flags = []
    score = 0

    payment_hits = []
    for pat in PAYMENT_PATTERNS:
        found = re.findall(pat, lower, re.IGNORECASE)
        if found:
            payment_hits.extend([f if isinstance(f, str) else " ".join(f) for f in found])
    if payment_hits:
        pts = 30
        score += pts
        flags.append({
            "id": "PAYMENT_DEMAND",
            "label": "Upfront Payment / Fee Demand",
            "points": pts,
            "severity": "High",
            "mitre": "T1566.002 / Fraudulent Advance Fee",
            "cwe": "CWE-602",
            "evidence": sorted(set(payment_hits))[:4],
            "why_risky": "Legitimate employers do not charge registration fees, security deposits, or training-kit costs before hiring.",
            "next_steps": "Stop all payments immediately, do not share UPI/QR receipts, and verify the role via the company official careers portal.",
        })

    sensitive_hits = []
    for pat in SENSITIVE_DATA_PATTERNS:
        for m in re.finditer(pat, lower, re.IGNORECASE):
            sensitive_hits.append(m.group(0))
    if sensitive_hits:
        pts = 30
        score += pts
        flags.append({
            "id": "SENSITIVE_DATA",
            "label": "Sensitive Identity / Financial Data Request",
            "points": pts,
            "severity": "High",
            "mitre": "T1598 (Phishing for Information)",
            "cwe": "CWE-200",
            "evidence": sorted(set(sensitive_hits))[:5],
            "why_risky": "Asking for government IDs, OTPs, passwords, or bank details early in recruiting enables identity theft and account takeover.",
            "next_steps": "Never send OTPs, passwords, or ID scans over chat/forms. Only share onboarding tax/bank forms inside a verified HR portal after signing an offer.",
        })

    urgency_hits = []
    for pat in URGENCY_PATTERNS:
        for m in re.finditer(pat, lower, re.IGNORECASE):
            urgency_hits.append(m.group(0))
    if urgency_hits:
        pts = 15
        score += pts
        flags.append({
            "id": "URGENCY_PRESSURE",
            "label": "Artificial Urgency & Pressure Tactics",
            "points": pts,
            "severity": "Medium",
            "mitre": "T1566 (Phishing)",
            "cwe": "CWE-451",
            "evidence": sorted(set(urgency_hits))[:4],
            "why_risky": "Scammers manufacture deadlines and scarcity so students act before verifying recruiter identities.",
            "next_steps": "Pause and verify independently using LinkedIn or official company directories; legitimate recruiters allow reasonable review time.",
        })

    domains = _extract_domains(text, sender_email)
    free_domains = [d for d in domains if d in FREE_EMAIL_DOMAINS]
    spoof_domains = [d for d in domains if _looks_like_brand_spoof(d)]
    if spoof_domains:
        pts = 20
        score += pts
        flags.append({
            "id": "LOOKALIKE_DOMAIN",
            "label": "Lookalike / Brand-Spoofed Sender Domain",
            "points": pts,
            "severity": "High",
            "mitre": "T1566.001 / T1656 (Impersonation)",
            "cwe": "CWE-346",
            "evidence": spoof_domains[:4],
            "why_risky": "Domain resembles a known organization but is not an exact match, indicating potential typosquatting.",
            "next_steps": "Inspect the full email headers and contact the organization official press or careers address directly.",
        })
    elif free_domains:
        pts = 12
        score += pts
        flags.append({
            "id": "FREE_EMAIL_DOMAIN",
            "label": "Free Webmail Domain Used for Hiring",
            "points": pts,
            "severity": "Medium",
            "mitre": "T1566 (Phishing)",
            "cwe": "CWE-290",
            "evidence": free_domains[:4],
            "why_risky": "While small startups occasionally use webmail, unsolicited offers from free providers warrant extra verification.",
            "next_steps": "Cross-check the recruiter profile on LinkedIn and request confirmation from a corporate domain if available.",
        })

    urls = URL_REGEX.findall(text)
    suspicious_urls = []
    for u in urls:
        parsed = urlparse(u)
        host = (parsed.hostname or "").lower()
        if host in SHORTENER_DOMAINS or any(host.endswith(f".{s}") for s in SHORTENER_DOMAINS):
            suspicious_urls.append(u)
        elif re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
            suspicious_urls.append(u)
        elif host.endswith((".zip", ".click", ".top", ".xyz", ".tk")):
            suspicious_urls.append(u)
    if suspicious_urls:
        pts = 15
        score += pts
        flags.append({
            "id": "SUSPICIOUS_LINKS",
            "label": "Shortened or Unusual URLs Detected",
            "points": pts,
            "severity": "Medium",
            "mitre": "T1566.002 (Spearphishing Link)",
            "cwe": "CWE-601",
            "evidence": suspicious_urls[:4],
            "why_risky": "URL shorteners and raw IP/high-risk TLDs hide the true destination and may lead to credential harvesters or malware.",
            "next_steps": "Avoid clicking shortened links; navigate manually to the official company website or job board.",
        })

    salary_hits = []
    for pat in NO_INTERVIEW_SALARY_PATTERNS:
        for m in re.finditer(pat, lower, re.IGNORECASE):
            salary_hits.append(m.group(0))
    if salary_hits:
        pts = 15
        score += pts
        flags.append({
            "id": "UNREALISTIC_OFFER",
            "label": "Unrealistic Pay / No-Interview Claim",
            "points": pts,
            "severity": "Medium",
            "mitre": "T1566 (Social Engineering)",
            "cwe": "CWE-840",
            "evidence": sorted(set(salary_hits))[:4],
            "why_risky": "Guaranteed placement or unusually high stipends without technical screening are classic bait indicators.",
            "next_steps": "Confirm the interview process, reporting manager, and published compensation band with university placement cells.",
        })

    score = min(100, score)
    if score >= 60:
        severity = "High"
        summary = "High scam probability: multiple strong fraud indicators detected. Do not pay or share sensitive data."
    elif score >= 25:
        severity = "Medium"
        summary = "Moderate caution: suspicious elements found. Verify independently before responding."
    else:
        severity = "Low"
        summary = "Low risk detected in text patterns, though basic verification of the recruiter is still recommended."

    resolved_title = (title or "").strip()
    if not resolved_title:
        first_line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "Untitled Offer")
        resolved_title = first_line[:70]

    return {
        "title": resolved_title,
        "sender_email": (sender_email or "").strip(),
        "risk_score": score,
        "severity": severity,
        "flags": flags,
        "summary": summary,
    }
