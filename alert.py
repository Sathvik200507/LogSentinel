import smtplib
from email.mime.text import MIMEText

EMAIL = "your_email@gmail.com"
APP_PASSWORD = "your_app_password"
TO_EMAIL = "receiver_email@gmail.com"


def send_alert(subject, message):

    try:
        msg = MIMEText(message)
        msg["Subject"] = subject
        msg["From"] = EMAIL
        msg["To"] = TO_EMAIL

        server = smtplib.SMTP("smtp.gmail.com", 587)
        server.starttls()
        server.login(EMAIL, APP_PASSWORD)
        server.sendmail(EMAIL, TO_EMAIL, msg.as_string())
        server.quit()

        print("Email alert sent!")

    except Exception as e:
        print("Email failed:", e)