# ScamCheck India

A scam message detector for common Indian scams. Paste an SMS, WhatsApp message, or link, and it returns a risk level (Low / Medium / High), the reasons, and what to do next.

**Live demo:** https://bharat-scam-signal.lovable.app

## Why I built this
Scams like fake KYC alerts, UPI collect requests, and fake job offers cost people real money every day. I wanted a simple tool anyone can use to check a message before they click.

## What it detects
- Fake KYC / bank alerts
- UPI / payment fraud
- Fake job offers
- Lottery / prize scams
- Courier / customs scams
- Electricity bill scams
- Urgency pressure words
- Suspicious links: shortened URLs, risky domain endings, raw IP addresses, and look-alike bank domains (for example `hdfc-verify.top` pretending to be HDFC)

## How it works
Each message is scored by rules (regex patterns for each scam type plus link checks). Score 5+ = High, 2 to 4 = Medium, below 2 = Low. The result includes plain-language reasons and advice such as reporting at cybercrime.gov.in or calling 1930.

## How to run
Requires Python 3 (no extra libraries).

```
python detector.py
```

Paste a message when prompted. Type `q` to quit.

## Example
```
Message: Dear customer, your HDFC account will be blocked. Update KYC now: http://hdfc-verify.top/login
Risk: HIGH (score 8)
 - Looks like: Fake KYC / bank alert
 - Link 'hdfc-verify.top' uses a domain ending often used in scams
 - Link 'hdfc-verify.top' imitates HDFC but is not hdfcbank.com
Advice: Don't click links or share OTP/UPI PIN. Report at cybercrime.gov.in or call 1930.
```

## Testing
`tests.py` runs 20 labelled messages (12 scams, 8 safe).

```
python tests.py
```

**Result: 19/20 (95%)**
- Missed: none
- False alarm: a genuine message about completing KYC at a branch

## Limitations
- Rule-based, so new scam wording can slip through
- Small test set (20 messages), not a scientific benchmark
- Can flag genuine bank messages that mention KYC

## Future improvements
- Add more scam categories (fake loan apps, fake customer care)
- Add an AI model for explanations and for messages the rules miss
- Test on a larger set of real messages

## Tech
Python (standard library only), web version built with Lovable.

## Author
Vishvesh V S, BCA student, Bengaluru
