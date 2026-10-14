import os
import requests
from dotenv import load_dotenv

load_dotenv()

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")


def send_telegram_alert(message):

    if not TELEGRAM_BOT_TOKEN:
        return {
            "success": False,
            "error": "Telegram bot token not configured"
        }

    if not TELEGRAM_CHAT_ID:
        return {
            "success": False,
            "error": "Telegram chat ID not configured"
        }

    url = (
        f"https://api.telegram.org/bot"
        f"{TELEGRAM_BOT_TOKEN}/sendMessage"
    )

    data = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": message
    }

    try:

        response = requests.post(
            url,
            data=data,
            timeout=10
        )

        result = response.json()

        if response.ok and result.get("ok"):

            return {
                "success": True,
                "message": "Telegram alert sent successfully"
            }

        return {
            "success": False,
            "error": result
        }

    except Exception as e:

        return {
            "success": False,
            "error": str(e)
        }


if __name__ == "__main__":

    result = send_telegram_alert(
        "🚨 KubeGuard M6 TEST ALERT\n\n"
        "This is a test security alert from KubeGuard."
    )

    print(result)
