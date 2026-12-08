"""
generate_dataset.py
--------------------
Generates a synthetic but realistic labeled dataset of phishing and
legitimate emails for training the AI Phishing Email Detector Pro model.

Run:
    python dataset/generate_dataset.py

Produces:
    dataset/phishing.csv  with columns: text, label (1 = phishing, 0 = legit)
"""

import random
import csv
import os

random.seed(42)

PHISHING_SENDERS = [
    "security@paypa1-support.com", "no-reply@amaz0n-verify.com",
    "alert@bankofamerica-secure.net", "support@apple-id-confirm.com",
    "admin@netflix-billing-update.com", "helpdesk@microsoft-office365-verify.com",
    "info@chase-alerts-online.com", "service@dhl-parcel-delivery.info",
    "noreply@irs-taxrefund.gov-secure.com", "team@linkedln-notifications.com",
]

LEGIT_SENDERS = [
    "notifications@github.com", "no-reply@accounts.google.com",
    "receipts@amazon.com", "team@slack.com", "hello@dropbox.com",
    "no-reply@zoom.us", "billing@digitalocean.com", "support@atlassian.com",
    "newsletter@nytimes.com", "hr@yourcompany.com",
]

URGENT_PHRASES = [
    "Your account will be suspended within 24 hours",
    "Immediate action required to avoid permanent closure",
    "We detected unusual activity on your account",
    "Your payment has failed, update your details now",
    "Final notice before account termination",
    "Your subscription has expired, renew immediately",
    "Unauthorized login attempt detected from a new device",
    "Your parcel could not be delivered, confirm your address",
]

PHISHING_BODIES = [
    "Dear Customer, {urgent}. Please verify your identity by clicking the link below and confirming your password and account details. {url} Failure to act within 24 hours will result in permanent suspension of your account.",
    "Dear User, {urgent}. To restore access, login here {url} and confirm your bank account and card number. This is an urgent security update required by our compliance team.",
    "ATTENTION: {urgent}. Click here to verify: {url} You must confirm your OTP and password within 12 hours or your account will be locked permanently.",
    "Congratulations! You have been selected as a winner of our reward program. Claim your free gift now by clicking {url} and entering your payment details to cover shipping.",
    "Your invoice #{inv} is overdue. {urgent}. Click {url} to review the invoice and update your billing/payment information immediately to avoid legal action.",
    "We noticed a login from an unrecognized device. {urgent}. Please confirm it was you and reset your password here: {url} or your account access will be revoked.",
    "Security Alert: {urgent}. Your bank requires you to verify your account information at {url}. Enter your card number, CVV and OTP to unlock your account.",
    "You've received a bitcoin transfer pending confirmation. {urgent}. Verify your wallet at {url} and provide your login credentials to claim the funds.",
]

LEGIT_BODIES = [
    "Hi, this is a confirmation that your order #{inv} has shipped and is on its way. You can track your package using the link in your account dashboard.",
    "Hello, your monthly statement is now available in your account. Log in through our official website at your convenience to review the details.",
    "Hi team, just a reminder that our meeting is scheduled for tomorrow at 10 AM. Let me know if you need to reschedule.",
    "Thank you for your recent purchase. Your receipt is attached for your records. If you have questions, reply to this email or visit our help center.",
    "Your weekly newsletter is here! Check out the latest articles and updates from our editorial team.",
    "This is an automated message to let you know your file has finished uploading successfully to your workspace.",
    "Hi, a new comment was added to the issue you're following on the repository. View the discussion in the app whenever you get a chance.",
    "Your recent expense report has been approved by your manager. No further action is needed at this time.",
]

SAFE_DOMAINS = ["github.com", "google.com", "dropbox.com", "slack.com", "atlassian.net", "digitalocean.com"]
SUSPICIOUS_DOMAINS = [
    "192.168.4.55", "bit.ly/3xJk9a", "tinyurl.com/verify-now",
    "paypa1-support.com/login", "amaz0n-verify.com/id",
    "secure-update-account.info/confirm", "192.0.2.15/verify",
]


def make_phishing_email():
    sender = random.choice(PHISHING_SENDERS)
    urgent = random.choice(URGENT_PHRASES)
    url = "http://" + random.choice(SUSPICIOUS_DOMAINS)
    inv = random.randint(10000, 99999)
    body = random.choice(PHISHING_BODIES).format(urgent=urgent, url=url, inv=inv)
    subject = random.choice([
        "URGENT: Verify Your Account Now", "Security Alert - Action Required",
        "Your Account Has Been Suspended", "Payment Failed - Update Now",
        "Congratulations - You Are a Winner!", "Final Notice: Account Closure",
    ])
    full = f"From: {sender}\nSubject: {subject}\n\n{body}"
    return full


def make_legit_email():
    sender = random.choice(LEGIT_SENDERS)
    url = "https://" + random.choice(SAFE_DOMAINS) + "/dashboard"
    inv = random.randint(10000, 99999)
    body = random.choice(LEGIT_BODIES).format(inv=inv)
    body += f" More details: {url}"
    subject = random.choice([
        "Your order has shipped", "Meeting reminder", "Weekly newsletter",
        "Your statement is ready", "Comment on your issue", "Expense report approved",
    ])
    full = f"From: {sender}\nSubject: {subject}\n\n{body}"
    return full


def generate(n_per_class=400):
    rows = []
    for _ in range(n_per_class):
        rows.append((make_phishing_email(), 1))
    for _ in range(n_per_class):
        rows.append((make_legit_email(), 0))
    random.shuffle(rows)
    return rows


if __name__ == "__main__":
    out_path = os.path.join(os.path.dirname(__file__), "phishing.csv")
    rows = generate(400)
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["text", "label"])
        writer.writerows(rows)
    print(f"Generated {len(rows)} rows -> {out_path}")
