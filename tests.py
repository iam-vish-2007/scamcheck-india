"""Accuracy test for the Scam Message Detector.
Put this file in the same folder as detector.py and run it.
A message counts as 'flagged' if the risk is MEDIUM or HIGH.
"""
from detector import analyze

# (message, is_scam)
SAMPLES = [
    # --- scam messages ---
    ("Dear customer, your SBI account will be blocked today. Update KYC immediately: http://sbi-kyc-update.xyz/login", True),
    ("HDFC Bank: Your PAN card is not updated. Update now to avoid account suspension: http://hdfc-pan.top", True),
    ("Congratulations! You have won Rs 25 lakh in lucky draw. Claim prize: bit.ly/abc", True),
    ("You have received a collect request. Enter UPI PIN to receive Rs 2000.", True),
    ("Earn 5000 per day work from home. Pay registration fee to start.", True),
    ("Your parcel is held at customs. Pay fee: bit.ly/xyz", True),
    ("Part time job offer! Like YouTube videos and earn Rs 3000 daily. Message on WhatsApp now", True),
    ("Your electricity will be disconnected tonight at 9:30 pm. Call 98XXXXXXXX immediately", True),
    ("Dear user, your Paytm KYC is expired. Click http://paytm-kyc.online to complete", True),
    ("Refund of Rs 4500 pending. Share your UPI details to receive refund", True),
    ("Congratulations, you won an iPhone in our lottery! Click http://45.12.88.10/claim", True),
    ("Your debit card is blocked. Call immediately to unblock", True),
    # --- safe messages ---
    ("Hi, are we meeting at 6 tomorrow?", False),
    ("Your OTP is 482913. Do not share it with anyone.", False),
    ("Your Amazon order will be delivered within 24 hours.", False),
    ("SBI: Rs 5000 credited to your account XX1234 on 20-Dec.", False),
    ("Mom: Please call me when you reach home.", False),
    ("Your electricity bill of Rs 1240 is generated. Pay by the 25th.", False),
    ("Reminder: Complete your KYC at the nearest branch with original documents.", False),
    ("Join our college hackathon, registration is free: https://example.edu.in", False),
]

correct = 0
missed, false_alarms = [], []

for text, is_scam in SAMPLES:
    flagged = analyze(text)["level"] != "LOW"
    if flagged == is_scam:
        correct += 1
    elif is_scam:
        missed.append(text)
    else:
        false_alarms.append(text)

print(f"Accuracy: {correct}/{len(SAMPLES)} = {correct / len(SAMPLES):.0%}")
print(f"\nMissed scams ({len(missed)}):")
for m in missed:
    print(" -", m)
print(f"\nFalse alarms ({len(false_alarms)}):")
for f in false_alarms:
    print(" -", f)
