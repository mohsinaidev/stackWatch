from __future__ import annotations

import smtplib
from collections.abc import Buffer
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from email.message import EmailMessage
from email.utils import format_datetime, getaddresses, make_msgid

from config.settings import Settings


@dataclass(frozen=True)
class SMTPSubmission:
    smtp_code: int
    accepted_recipients: int
    refused_recipients: int


class SMTPAcceptanceUnknown(smtplib.SMTPException):
    """The connection failed during DATA, so acceptance cannot be established."""


class ReceiptSMTP(smtplib.SMTP):
    data_started = False
    data_reply: tuple[int, bytes] | None = None

    def data(self, msg: str | Buffer) -> tuple[int, bytes]:
        self.data_started = True
        reply = super().data(msg)
        self.data_reply = reply
        return reply


class ReceiptSMTPSSL(smtplib.SMTP_SSL, ReceiptSMTP):
    pass


def default_smtp_sender(
    settings: Settings,
    *,
    subject: str,
    html_body: str,
    text_body: str,
    message_id: str | None = None,
) -> SMTPSubmission:
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = settings.report_from
    message["To"] = settings.report_to
    message["Message-ID"] = message_id or make_msgid(domain="stackwatch.invalid")
    message["Date"] = format_datetime(datetime.now(UTC))
    message.set_content(text_body)
    message.add_alternative(html_body, subtype="html")
    recipients = list(dict.fromkeys(address for _, address in getaddresses([settings.report_to]) if address))
    if not recipients:
        raise ValueError("REPORT_TO contains no recipient address")

    smtp_class = ReceiptSMTPSSL if settings.smtp_tls_mode == "ssl" else ReceiptSMTP
    smtp = smtp_class(settings.smtp_host, settings.smtp_port, timeout=15)
    try:
        smtp.ehlo()
        if settings.smtp_tls_mode == "starttls":
            smtp.starttls()
            smtp.ehlo()
        if settings.smtp_username:
            smtp.login(settings.smtp_username, settings.smtp_password)
        refused = smtp.send_message(message, to_addrs=recipients)
        # send_message returns recipient refusals, not the final DATA reply.
        # Only that final 250 proves the message was accepted for relay/delivery.
        if smtp.data_reply is None or smtp.data_reply[0] != 250:
            raise SMTPAcceptanceUnknown("No final SMTP 250 acceptance reply was recorded")
        return SMTPSubmission(smtp.data_reply[0], len(recipients) - len(refused), len(refused))
    except smtplib.SMTPResponseException:
        raise
    except (smtplib.SMTPServerDisconnected, OSError) as error:
        if smtp.data_reply is not None:
            # A reset can disconnect after an explicit rejection. Keep that
            # rejection instead of converting a known result to uncertainty.
            raise smtplib.SMTPDataError(*smtp.data_reply) from error
        if smtp.data_started:
            raise SMTPAcceptanceUnknown(
                "Connection lost during SMTP DATA; check provider before retrying"
            ) from error
        raise
    finally:
        # A failed QUIT cannot undo an already accepted message or justify a resend.
        try:
            with suppress(smtplib.SMTPException, OSError):
                smtp.quit()
        finally:
            with suppress(OSError):
                smtp.close()
