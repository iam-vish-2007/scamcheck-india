"""Scam Message Detector (starter version).

Checks an SMS / WhatsApp message for common Indian scam patterns
and gives a risk level with reasons and advice.
Only uses Python's standard library, so it runs anywhere.
"""
import re

# (category, points, regex patterns)
RULES = [
    ("Fake KYC / bank alert", 3, [
        r"\bkyc\b", r"account.*(blocked|suspended|freeze)",
        r"update.*(pan|aadhaar|aadhar)", r"(debit|credit) card.*(blocked|expired)"]),
    ("UPI / payment fraud", 3, [
        r"collect request", r"enter.*upi pin",
        r"scan.*to receive", r"refund.*upi"]),
    ("Fake job offer", 2, [
        r"work from home", r"earn.*(per day|daily)",
        r"part.?time job", r"registration fee"]),
    ("Lottery / prize scam", 3, [
        r"you (have )?won", r"lottery", r"lucky draw", r"claim.*prize"]),
    ("Courier / customs scam", 2, [
        r"customs", r"parcel.*(held|stuck)",
        r"delivery.*(failed|pending).*(fee|pay)"]),
    ("Urgency pressure", 1, [
        r"urgent", r"immediately", r"within 24 hours",
        r"last chance", r"act now"]),
    ("Electricity bill scam", 3, [r"electricity.*(disconnect|cut)"]),
]

SHORTENERS = ("bit.ly", "tinyurl.com", "cutt.ly", "rb.gy", "is.gd", "t.co/")
BAD_TLDS = (".xyz", ".top", ".click", ".icu", ".site", ".online", ".info")
BRANDS = {
    "sbi": "sbi.co.in", "hdfc": "hdfcbank.com", "icici": "icicibank.com",
    "axis": "axisbank.com", "paytm": "paytm.com", "phonepe": "phonepe.com",
}


def find_urls(text):
    return re.findall(r"(?:https?://|www\.)[^\s]+", text, re.I)


def get_host(url):
    host = re.sub(r"^https?://", "", url.lower()).split("/")[0]
    host = host.strip(".,)")
    if host.startswith("www."):
        host = host[4:]
    return host


def check_urls(text):
    """Return (points, reasons) for suspicious links."""
    points, reasons = 0, []
    lowered = text.lower()
    if any(s in lowered for s in SHORTENERS):
        points += 2
        reasons.append("Contains a shortened link that hides the real website")
    for url in find_urls(text):
        host = get_host(url)
        if host.endswith(BAD_TLDS):
            points += 2
            reasons.append(f"Link '{host}' uses a domain ending often used in scams")
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}(:\d+)?", host):
            points += 3
            reasons.append(f"Link uses a raw IP address ({host})")
        for brand, official in BRANDS.items():
            if brand in host and not (host == official or host.endswith("." + official)):
                points += 3
                reasons.append(f"Link '{host}' imitates {brand.upper()} but is not {official}")
                break
    return points, reasons


def analyze(text):
    lowered = text.lower()
    score, reasons = 0, []

    for category, points, patterns in RULES:
        if any(re.search(p, lowered) for p in patterns):
            score += points
            reasons.append(f"Looks like: {category}")

    url_points, url_reasons = check_urls(text)
    score += url_points
    reasons += url_reasons

    if score >= 5:
        level = "HIGH"
    elif score >= 2:
        level = "MEDIUM"
    else:
        level = "LOW"

    if level == "LOW":
        advice = "No obvious scam signs, but stay careful with unknown senders."
    else:
        advice = ("Don't click links or share OTP/UPI PIN. Report at "
                  "cybercrime.gov.in or call 1930.")
    return {"score": score, "level": level, "reasons": reasons, "advice": advice}


if __name__ == "__main__":
    print("Scam Message Detector. Paste a message (or 'q' to quit).")
    while True:
        msg = input("\nMessage: ").strip()
        if msg.lower() == "q":
            break
        r = analyze(msg)
        print(f"Risk: {r['level']} (score {r['score']})")
        for reason in r["reasons"]:
            print(" -", reason)
        print("Advice:", r["advice"])
