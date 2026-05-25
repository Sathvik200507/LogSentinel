from groq import Groq
from dotenv import load_dotenv
import os

load_dotenv()

client = Groq(api_key=os.getenv("GROQ_API_KEY"))

def analyze_logs(log_text):

    # LIMIT LOG SIZE (VERY IMPORTANT)
    log_text = log_text[-1500:]

    prompt = f"""
You are a SOC cybersecurity analyst.

Analyze logs and return:
- threats
- attack type
- severity

Logs:
{log_text}
"""

    response = client.chat.completions.create(

        model="llama-3.1-8b-instant",

        messages=[{"role": "user", "content": prompt}],

        temperature=0.3,
        max_tokens=700
    )

    return response.choices[0].message.content