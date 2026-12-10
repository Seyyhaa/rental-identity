import smtplib
from email import message_from_bytes, policy

import pytest

from app.accounts import service
from app.accounts.mail import compose

LINK = "https://motokh.example/account?action=verify&token=abc&x=<1>"


@pytest.fixture(autouse=True)
def mail_env(monkeypatch):
    monkeypatch.setenv("SMTP_FROM", "noreply@motokh.example")
    monkeypatch.setenv("APP_ORIGIN", "https://motokh.example")
    monkeypatch.delenv("SMTP_REPLY_TO", raising=False)


@pytest.mark.parametrize(
    ("kind", "subject", "phrase"),
    [
        ("verify", "Confirm your email address for MotoKh", "30 minutes"),
        ("reset", "Reset your MotoKh password", "current password will keep"),
        ("invite", "Invitation to join Mekong Moto on MotoKh", "Finance staff"),
    ],
)
def test_account_email_is_complete(kind, subject, phrase):
    message = compose(
        kind, "renter@example.test", LINK, {"shop": "Mekong Moto", "role": "finance"}
    )
    assert message["Subject"] == subject
    assert message["From"] == "MotoKh <noreply@motokh.example>"
    assert message["Date"]
    assert message["Message-ID"].endswith("@motokh.example>")
    assert message["Auto-Submitted"] == "auto-generated"
    assert message.get_content_type() == "multipart/alternative"
    text = message.get_body(("plain",)).get_content()
    html = message.get_body(("html",)).get_content()
    assert LINK in text and phrase in text
    assert "Hello," in text and "The MotoKh team" in text
    assert "x=&lt;1&gt;" in html and "<1>" not in html
    assert phrase in html


def test_existing_display_name_is_kept(monkeypatch):
    monkeypatch.setenv("SMTP_FROM", "MotoKh Rentals <hello@motokh.example>")
    message = compose("verify", "renter@example.test", LINK)
    assert message["From"] == "MotoKh Rentals <hello@motokh.example>"


class FakeSMTP:
    sent = []

    def __init__(self, host, port, timeout):
        self.host = host

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def send_message(self, message):
        self.sent.append(message.as_bytes())


def test_send_link_sends_one_message(monkeypatch):
    FakeSMTP.sent = []
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setenv("SMTP_HOST", "smtp.example")
    monkeypatch.setenv("SMTP_STARTTLS", "false")
    monkeypatch.delenv("SMTP_USER", raising=False)
    service.send_link("reset", "renter@example.test", "token-123")
    assert len(FakeSMTP.sent) == 1
    received = message_from_bytes(FakeSMTP.sent[0], policy=policy.default)
    assert received["Subject"] == "Reset your MotoKh password"
    assert "action=reset&token=token-123" in received.get_body(("plain",)).get_content()


def test_send_link_without_token_sends_nothing(monkeypatch):
    monkeypatch.setattr(smtplib, "SMTP", lambda *a, **k: pytest.fail("no send"))
    service.send_link("verify", "renter@example.test", None)
