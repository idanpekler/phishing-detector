import ipaddress
import re
import sys
from difflib import SequenceMatcher
from email import message_from_bytes, policy
from urllib.parse import urlparse

from history import save_history

SUSPICIOUS_ENDINGS = (
    ".xyz", ".top", ".click", ".zip", ".icu",
    ".tk", ".ml", ".ga", ".cf", ".gq",
    ".buzz", ".rest", ".quest", ".cam", ".monster",
)

KNOWN_BRANDS = {
    "paypal": ("paypal.com", "paypalobjects.com", "paypal.me"),
    "google": (
        "google.com", "google.co.il", "googleapis.com", "googleusercontent.com",
        "googlemail.com", "google-analytics.com", "googletagmanager.com",
        "google.de", "withgoogle.com", "c.gle", "g.co", "goo.gl",
    ),
    "microsoft": ("microsoft.com", "microsoftonline.com", "microsoft365.com", "outlook.com", "aka.ms"),
    "amazon": (
        "amazon.com", "amazon.co.uk", "amazon.de", "amazonaws.com", "amazonses.com",
        "media-amazon.com", "ssl-images-amazon.com", "awstrack.me",
    ),
    "facebook": ("facebook.com", "facebookmail.com"),
    "instagram": ("instagram.com",),
    "netflix": ("netflix.com",),
    "linkedin": ("linkedin.com",),
    "whatsapp": ("whatsapp.com", "whatsapp.net"),
    "dropbox": ("dropbox.com", "dropboxmail.com", "dropboxusercontent.com"),
    "github": ("github.com", "githubusercontent.com", "githubassets.com", "github.io"),
    "apple": ("apple.com",),
    "spotify": ("spotify.com", "spotifycdn.com"),
    "aliexpress": ("aliexpress.com",),
    "fedex": ("fedex.com",),
    "leumi": ("leumi.co.il", "bankleumi.co.il"),
    "hapoalim": ("bankhapoalim.co.il",),
    "isracard": ("isracard.co.il",),
    "discountbank": ("discountbank.co.il",),
}

SUSPICIOUS_PHRASES = [
    "urgent",
    "act now",
    "immediate action",
    "account will be closed",
    "account has been suspended",
    "verify your password",
    "verify your account",
    "confirm your identity",
    "update your payment",
    "unusual activity",
    "click here",
    "dear customer",
    "you have won",
    "gift card",
    "דחוף",
    "חשבונך נחסם",
    "החשבון ייסגר",
    "אמת את הסיסמה",
    "לחץ כאן",
    "לקוח יקר",
]

DANGEROUS_FILES = (
    ".exe", ".bat", ".js", ".scr", ".cmd", ".vbs", ".msi", ".ps1",
    ".docm", ".xlsm", ".html", ".iso", ".lnk", ".hta", ".jar",
)
DOCUMENT_TYPES = ("pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt")


def looks_like(brand, clean):
    if brand in clean:
        return True

    for part in clean.replace("-", ".").split("."):
        if SequenceMatcher(None, part, brand).ratio() >= 0.85:
            return True
    return False


def is_real(domain, real_domains):
    for real_domain in real_domains:
        if domain == real_domain or domain.endswith("." + real_domain):
            return True
    return False


def is_fake(domain):
    clean = domain.replace("1", "l").replace("0", "o")

    for brand, real_domains in KNOWN_BRANDS.items():
        if looks_like(brand, clean) and not is_real(domain, real_domains):
            return True
    return False


def is_fake_name(name, domain):
    words = re.findall(r"\w+", name.lower())

    for brand, real_domains in KNOWN_BRANDS.items():
        if brand in words and not is_real(domain, real_domains):
            return True
    return False


def is_ip(host):
    if host.isdigit():
        return True

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def get_links(text):
    links = []
    for link in re.findall(r"(?:https?://|www\.)[^\s\"'<>()]+", text, re.IGNORECASE):
        if link.lower().startswith("www."):
            link = "http://" + link

        try:
            parsed = urlparse(link.rstrip(".,;:!?]"))
        except ValueError:
            continue

        if parsed.hostname:
            links.append(parsed)
    return links


def get_hosts(text):
    hosts = []
    for link in get_links(text):
        if link.hostname not in hosts:
            hosts.append(link.hostname)
    return hosts


def has_hidden_address(text):
    for link in get_links(text):
        if link.username:
            return True
    return False


def has_misleading_text(text):
    pattern = r"<a\s[^>]{0,500}href=[\"']?([^\"'\s>]+)[^>]{0,500}>(.{0,500}?)</a>"

    for address, shown in re.findall(pattern, text, re.IGNORECASE | re.DOTALL):
        shown = re.sub(r"<[^>]*>", "", shown).lower()

        for host in get_hosts(address):
            for real_domains in KNOWN_BRANDS.values():
                if any(domain in shown for domain in real_domains) and not is_real(host, real_domains):
                    return True
    return False


def read_email(data):
    message = message_from_bytes(data, policy=policy.default)

    if "MIME-Version" not in message:
        return data.decode("utf-8", errors="replace")

    lines = ["From: " + str(message["From"]), str(message["Subject"])]

    for part in message.walk():
        filename = part.get_filename()

        if filename:
            lines.append("Attachment: " + filename)
        elif part.get_content_maintype() == "text":
            content = part.get_payload(decode=True)
            charset = part.get_content_charset() or "utf-8"
            try:
                lines.append(content.decode(charset, errors="replace"))
            except (LookupError, ValueError):
                lines.append(content.decode("utf-8", errors="replace"))

    return "\n".join(lines)


def analyze(text):
    score = 0
    reasons = []

    for host in get_hosts(text):
        if is_ip(host):
            score += 30
            reasons.append("Link uses an IP address: " + host)

        if host.endswith(SUSPICIOUS_ENDINGS):
            score += 10
            reasons.append("Uncommon domain ending: " + host)

        if is_fake(host):
            score += 30
            reasons.append("Link pretends to be a known company: " + host)

    if has_hidden_address(text):
        score += 30
        reasons.append("Link hides its real address with @")

    if has_misleading_text(text):
        score += 30
        reasons.append("Link shows a known company but leads to another site")

    for line in text.splitlines():
        if line.startswith("From:"):
            sender_name = line.replace("From:", "").split("<")[0]
            sender_domain = line.split("@")[-1].replace(">", "").strip().lower()

            if is_fake(sender_domain):
                score += 30
                reasons.append("Sender pretends to be a known company: " + sender_domain)
            elif is_fake_name(sender_name, sender_domain):
                score += 30
                reasons.append("Sender name does not match the address: " + sender_domain)

        if line.startswith("Attachment:"):
            filename = line.replace("Attachment:", "").strip().lower()

            if filename.endswith(DANGEROUS_FILES):
                score += 30
                reasons.append("Dangerous attachment type: " + filename)

            parts = filename.split(".")
            if len(parts) > 2 and parts[-2] in DOCUMENT_TYPES:
                score += 15
                reasons.append("Double file extension: " + filename)

    lower_text = text.lower()
    for phrase in SUSPICIOUS_PHRASES:
        if phrase in lower_text:
            score += 5
            reasons.append("Suspicious wording: " + phrase)

    score = min(score, 100)

    if score >= 60:
        verdict = "Likely phishing"
    elif score >= 30:
        verdict = "Suspicious"
    else:
        verdict = "Looks safe"

    return {"score": score, "result": verdict, "reasons": reasons}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python detector.py <email file>")
        sys.exit(1)

    email_file = sys.argv[1]

    with open(email_file, "rb") as file:
        text = read_email(file.read())

    analysis = analyze(text)
    save_history(email_file, analysis)

    print("Score:", analysis["score"], "/ 100")
    print("Result:", analysis["result"])
    for reason in analysis["reasons"]:
        print("-", reason)