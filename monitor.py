import time
from detector import detect_threat

LOG_FILE = r"C:\xampp\apache\logs\access.log"

def follow(file):
    file.seek(0, 2)

    while True:
        line = file.readline()

        if not line:
            time.sleep(0.5)
            continue

        yield line

with open(LOG_FILE, "r", encoding="utf-8", errors="ignore") as file:
    loglines = follow(file)

    for line in loglines:

        threat = detect_threat(line)

        print("\n===================")
        print("Threat:", threat)
        print(line)