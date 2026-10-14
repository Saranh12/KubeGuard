import os
import smtplib
from email.mime.text import MIMEText
from dotenv import load_dotenv


load_dotenv()


def send_email_alert(message):

    sender = os.getenv("EMAIL_SENDER")
    password = os.getenv("EMAIL_APP_PASSWORD")
    receiver = os.getenv("EMAIL_RECEIVER")

    if not sender or not password or not receiver:
        return {
            "success": False,
            "error": "Email configuration missing"
        }

    try:

        email = MIMEText(message)

        email["Subject"] = "KubeGuard Security Alert"
        email["From"] = sender
        email["To"] = receiver

        with smtplib.SMTP_SSL(
            "smtp.gmail.com",
            465
        ) as server:

            server.login(sender, password)

            server.sendmail(
                sender,
                receiver,
                email.as_string()
            )

        return {
            "success": True,
            "message": "Email alert sent successfully"
        }

    except Exception as e:

        return {
            "success": False,
            "error": str(e)
        }
