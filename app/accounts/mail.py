"""Transactional account emails.

Each message carries the headers mail providers expect from legitimate senders
(display-name From, Date, a Message-ID on the sender's domain, Auto-Submitted)
and both a plain-text and an HTML part with the same content.
"""

import os
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid, parseaddr
from html import escape

BRAND = "MotoKh"
ROLE_NAMES = {"staff": "Operations staff", "finance": "Finance staff"}


def sender():
    configured = os.getenv("SMTP_FROM", "motokh@example.test")
    name, address = parseaddr(configured)
    return formataddr((name or os.getenv("SMTP_FROM_NAME", BRAND), address)), address


def content(kind, link, context=None):
    context = context or {}
    if kind == "verify":
        return {
            "subject": "Confirm your email address for MotoKh",
            "heading": "Confirm your email address",
            "intro": [
                "Thank you for creating a MotoKh account.",
                "Please confirm that this email address belongs to you so you can "
                "book motorbikes and bicycles and receive your rental updates.",
            ],
            "action": "Confirm email address",
            "expiry": "This link expires in 30 minutes and can be used once.",
            "ignore": "If you did not create a MotoKh account, you can ignore this "
            "email. No account will be activated without confirmation.",
        }
    if kind == "reset":
        return {
            "subject": "Reset your MotoKh password",
            "heading": "Reset your password",
            "intro": [
                "We received a request to reset the password for your MotoKh account.",
                "Choose a new password using the button below.",
            ],
            "action": "Choose a new password",
            "expiry": "This link expires in 30 minutes and can be used once.",
            "ignore": "If you did not request a password reset, you can ignore this "
            "email. Your current password will keep working.",
        }
    shop = context.get("shop") or "a rental shop"
    role = ROLE_NAMES.get(context.get("role"), "team member")
    return {
        "subject": f"Invitation to join {shop} on MotoKh",
        "heading": f"You're invited to join {shop}",
        "intro": [
            f"The owner of {shop} has invited you to join their team on MotoKh "
            f"as {role}.",
            "Sign in or create a MotoKh account with this email address, then "
            "accept the invitation using the button below.",
        ],
        "action": "Accept invitation",
        "expiry": "This invitation expires in 24 hours and can be used once.",
        "ignore": "If you were not expecting this invitation, you can ignore this "
        "email and no access will be granted.",
    }


def text_body(parts, link):
    lines = ["Hello,", "", *parts["intro"], "", f"{parts['action']}:", link, ""]
    lines += [parts["expiry"], "", parts["ignore"], "", "Kind regards,", "The MotoKh team"]
    lines += ["", "--", footer()]
    return "\n".join(lines) + "\n"


def footer():
    origin = os.getenv("APP_ORIGIN", "")
    return (
        "MotoKh - motorbike and bicycle rentals in Cambodia\n"
        f"{origin}\n"
        "This is an automated message about your MotoKh account. "
        "Replies to this address are not monitored."
    )


def html_body(parts, link):
    intro = "".join(
        f'<p style="margin:0 0 14px;line-height:1.6">{escape(p)}</p>'
        for p in parts["intro"]
    )
    url = escape(link, quote=True)
    origin = escape(os.getenv("APP_ORIGIN", ""))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(parts["subject"])}</title></head>
<body style="margin:0;padding:0;background:#f4f5f7;font-family:Arial,Helvetica,sans-serif;color:#1f2933">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f5f7;padding:24px 12px">
<tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#ffffff;border-radius:8px;border:1px solid #e1e4e8">
<tr><td style="padding:20px 28px;border-bottom:1px solid #e1e4e8;font-size:20px;font-weight:bold;color:#0f6b4f">MotoKh</td></tr>
<tr><td style="padding:28px">
<h1 style="margin:0 0 18px;font-size:22px;color:#1f2933">{escape(parts["heading"])}</h1>
<p style="margin:0 0 14px;line-height:1.6">Hello,</p>
{intro}
<table role="presentation" cellpadding="0" cellspacing="0" style="margin:22px 0"><tr>
<td style="border-radius:6px;background:#0f6b4f">
<a href="{url}" style="display:inline-block;padding:12px 22px;color:#ffffff;text-decoration:none;font-weight:bold">{escape(parts["action"])}</a>
</td></tr></table>
<p style="margin:0 0 14px;line-height:1.6;font-size:14px;color:#52606d">{escape(parts["expiry"])}</p>
<p style="margin:0 0 6px;font-size:13px;color:#52606d">If the button does not work, copy this address into your browser:</p>
<p style="margin:0 0 18px;font-size:13px;word-break:break-all"><a href="{url}" style="color:#0f6b4f">{url}</a></p>
<p style="margin:0 0 14px;line-height:1.6;font-size:14px;color:#52606d">{escape(parts["ignore"])}</p>
<p style="margin:18px 0 0;line-height:1.6">Kind regards,<br>The MotoKh team</p>
</td></tr>
<tr><td style="padding:16px 28px;border-top:1px solid #e1e4e8;font-size:12px;line-height:1.5;color:#7b8794">
MotoKh &middot; motorbike and bicycle rentals in Cambodia<br>
<a href="{origin}" style="color:#7b8794">{origin}</a><br>
This is an automated message about your MotoKh account. Replies to this address are not monitored.
</td></tr>
</table></td></tr></table></body></html>
"""


def compose(kind, address, link, context=None):
    parts = content(kind, link, context)
    from_header, from_address = sender()
    message = EmailMessage()
    message["From"] = from_header
    message["To"] = address
    message["Subject"] = parts["subject"]
    message["Date"] = formatdate(usegmt=True)
    domain = from_address.rpartition("@")[2] or "motokh.local"
    message["Message-ID"] = make_msgid(domain=domain)
    if os.getenv("SMTP_REPLY_TO"):
        message["Reply-To"] = os.environ["SMTP_REPLY_TO"]
    message["Auto-Submitted"] = "auto-generated"
    message.set_content(text_body(parts, link))
    message.add_alternative(html_body(parts, link), subtype="html")
    return message
