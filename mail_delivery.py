import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path
from tempfile import NamedTemporaryFile

import certifi
from email_validator import validate_email


def smtp_tls_context():
    context = ssl.create_default_context()
    # Some Python installations have no CA bundle. OpenSSL loads CA directories lazily.
    if not context.cert_store_stats()["x509_ca"] and not ssl.get_default_verify_paths().capath:
        context.load_verify_locations(cafile=certifi.where())
    return context


def send_activation(config, email, link):
    send_email(
        config, email, "Активація облікового запису",
        "Щоб підтвердити електронну адресу, відкрийте посилання та натисніть "
        "«Активувати акаунт».\n\n"
        f"{link}\n\n"
        "Посилання одноразове й діє одну годину. Якщо ви не реєструвалися, "
        "проігноруйте цей лист.",
    )


def send_email(config, email, subject, body):
    host = config["SMTP_HOST"]
    sender = config["MAIL_FROM"] or config["SMTP_USERNAME"]
    if host and not sender:
        raise ValueError("Set MAIL_FROM or SMTP_USERNAME for SMTP delivery")

    message = EmailMessage()
    message["From"] = sender or "no-reply@localhost"
    message["To"] = validate_email(email, check_deliverability=False, allow_smtputf8=False).ascii_email
    message["Subject"] = subject
    message.set_content(body, cte="base64" if host else "8bit")

    if not host:
        outbox = Path(config["OUTBOX"])
        outbox.mkdir(mode=0o700, parents=True, exist_ok=True)
        with NamedTemporaryFile(dir=outbox, suffix=".eml", delete=False) as file:
            file.write(message.as_bytes())
        return

    port = int(config["SMTP_PORT"])
    context = smtp_tls_context()
    if port == 465:
        connection = smtplib.SMTP_SSL(host, port, timeout=10, context=context)
    else:
        connection = smtplib.SMTP(host, port, timeout=10)
    with connection as smtp:
        if port != 465:
            smtp.starttls(context=context)
        if config["SMTP_USERNAME"]:
            smtp.login(config["SMTP_USERNAME"], config["SMTP_PASSWORD"])
        smtp.send_message(message)
