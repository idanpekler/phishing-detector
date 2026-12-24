from difflib import SequenceMatcher
from urllib.parse import urlparse

from history import save_history

SUSPICIOUS_ENDINGS = (
    ".xyz", ".top", ".click", ".zip", ".icu",
    ".tk", ".ml", ".ga", ".cf", ".gq",
    ".buzz", ".rest", ".quest", ".cam", ".monster",
)

KNOWN_BRANDS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "amazon": "amazon.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "netflix": "netflix.com",
    "linkedin": "linkedin.com",
    "whatsapp": "whatsapp.com",
    "dropbox": "dropbox.com",
    "github": "github.com",
    "fedex": "fedex.com",
    "leumi": "leumi.co.il",
    "hapoalim": "bankhapoalim.co.il",
    "isracard": "isracard.co.il",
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

DANGEROUS_FILES = (".exe", ".bat", ".js", ".scr", ".cmd", ".vbs", ".msi", ".ps1")
DOCUMENT_TYPES = ("pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt")


def looks_like(brand, clean):
    if brand in clean:
        return True

    for part in clean.replace("-", ".").split("."):
        if SequenceMatcher(None, part, brand).ratio() >= 0.85:
            return True
    return False


def is_fake(domain):
    clean = domain.replace("1", "l").replace("0", "o")
    for brand, real_domain in KNOWN_BRANDS.items():
        if looks_like(brand, clean):
            if domain != real_domain and not domain.endswith("." + real_domain):
                return True
    return False


def analyze(text):
    score = 0
    reasons = []

    for word in text.split():
        if word.startswith("http://") or word.startswith("https://"):
            host = urlparse(word).hostname or ""

            if host.replace(".", "").isdigit():
                score += 30
                reasons.append("Link uses an IP address: " + host)

            if host.endswith(SUSPICIOUS_ENDINGS):
                score += 10
                reasons.append("Uncommon domain ending: " + host)

            if is_fake(host):
                score += 30
                reasons.append("Link pretends to be a known company: " + host)

    for line in text.splitlines():
        if line.startswith("From:"):
            sender_domain = line.split("@")[-1].replace(">", "").strip().lower()

            if is_fake(sender_domain):
                score += 30
                reasons.append("Sender pretends to be a known company: " + sender_domain)

        if line.startswith("Attachment:"):
            filename = line.replace("Attachment:", "").strip().lower()

            if filename.endswith(DANGEROUS_FILES):
                score += 25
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
    email_file = "samples/phishing1.txt"

    with open(email_file, encoding="utf-8") as file:
        text = file.read()

    analysis = analyze(text)
    save_history(email_file, analysis)

    print("Score:", analysis["score"], "/ 100")
    print("Result:", analysis["result"])
    for reason in analysis["reasons"]:
        print("-", reason)