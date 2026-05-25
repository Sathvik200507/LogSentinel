import streamlit as st
import pandas as pd
import time
import re
from collections import Counter

from detector import detect_threat
from ai_analysis import analyze_logs
from rag_store import add_logs, query_logs


# ---------------- FILE PATHS ----------------
LOG_SOURCES = {
    "apache": r"C:\xampp\apache\logs\access.log",
    "firewall": r"C:\logs\firewall.log",
    "auth": r"C:\logs\auth.log"
}

st.set_page_config(page_title="AI SOC Dashboard", layout="wide")

st.title("🛡️ AI SOC + Hybrid Incident Intelligence System")
st.caption("Real-time Log Monitoring + AI + RAG + Threat Intelligence")


# ---------------- SESSION ----------------
if "all_logs" not in st.session_state:
    st.session_state.all_logs = {
        "apache": [],
        "firewall": [],
        "auth": []
    }

if "log_pos" not in st.session_state:
    st.session_state.log_pos = {
        "apache": 0,
        "firewall": 0,
        "auth": 0
    }

if "ai_answer" not in st.session_state:
    st.session_state.ai_answer = ""

if "rag_answer" not in st.session_state:
    st.session_state.rag_answer = ""

if "rag_indexed" not in st.session_state:
    st.session_state.rag_indexed = False


# ---------------- SOURCE SELECT ----------------
source = st.selectbox(
    "Select Log Source",
    ["apache", "firewall", "auth"]
)


# ---------------- INITIAL LOG LOAD ----------------
if len(st.session_state.all_logs[source]) == 0:

    try:

        with open(
            LOG_SOURCES[source],
            "r",
            encoding="utf-8",
            errors="ignore"
        ) as f:

            initial_logs = [
                line.strip()
                for line in f.readlines()[-150:]
                if line.strip()
            ]

            st.session_state.all_logs[source] = initial_logs

            st.session_state.log_pos[source] = f.tell()

            print("\n========== INITIAL LOG LOAD ==========")
            print(f"SOURCE: {source}")
            print(f"INITIAL LOGS LOADED: {len(initial_logs)}")

    except Exception as e:

        print(f"INITIAL LOAD ERROR: {e}")


# ---------------- READ LOGS ----------------
def read_new_logs(file_path, pos):

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:

        f.seek(pos)

        return f.readlines(), f.tell()


# ---------------- LIVE STREAM ----------------
st.toggle("🔁 Live Log Streaming", key="auto_refresh")

if st.session_state.auto_refresh:

    new_logs, new_pos = read_new_logs(
        LOG_SOURCES[source],
        st.session_state.log_pos[source]
    )

    st.session_state.log_pos[source] = new_pos

    for log in new_logs:

        clean = log.strip()

        if clean:
            st.session_state.all_logs[source].append(clean)

    print("\n========== LIVE STREAM ==========")
    print(f"NEW LOGS ADDED: {len(new_logs)}")
    print(f"TOTAL LOGS IN MEMORY: {len(st.session_state.all_logs[source])}")

    time.sleep(2)

    st.rerun()


# ---------------- MANUAL REFRESH ----------------
if st.button("🔄 Refresh Logs Now"):

    new_logs, new_pos = read_new_logs(
        LOG_SOURCES[source],
        st.session_state.log_pos[source]
    )

    st.session_state.log_pos[source] = new_pos

    added = 0

    for log in new_logs:

        clean = log.strip()

        if clean:
            st.session_state.all_logs[source].append(clean)
            added += 1

    print("\n========== MANUAL REFRESH ==========")
    print(f"NEW LOGS ADDED: {added}")
    print(f"TOTAL LOGS IN MEMORY: {len(st.session_state.all_logs[source])}")

    st.success("Logs refreshed!")


# ---------------- COMBINE LOGS ----------------
logs = st.session_state.all_logs[source][-150:]

print("\n========== CURRENT SESSION ==========")
print(f"CURRENT SOURCE: {source}")
print(f"LOGS CURRENTLY USED: {len(logs)}")


# ---------------- PROCESS LOGS ----------------
def process_logs(logs):

    table = []

    ips = []
    attacks = []
    combined = []

    methods = []
    endpoints = []
    status_codes = []
    user_agents = []

    ip_regex = r"(\d+\.\d+\.\d+\.\d+)"
    endpoint_regex = r'"(GET|POST|PUT|DELETE|PATCH)\s(.*?)\sHTTP'
    status_regex = r'"\s(\d{3})\s'
    ua_regex = r'"([^"]*)"$'

    normal = 0
    suspicious = 0

    suspicious_ip_counter = {}
    severity_counter = {
        "Low": 0,
        "Medium": 0,
        "High": 0
    }

    for log in logs:

        threat = detect_threat(log)

        combined.append(log)

        # ---------------- IPS ----------------
        found_ips = re.findall(ip_regex, log)

        ips.extend(found_ips)

        # ---------------- METHODS / ENDPOINTS ----------------
        endpoint_match = re.search(endpoint_regex, log)

        if endpoint_match:

            methods.append(endpoint_match.group(1))
            endpoints.append(endpoint_match.group(2))

        # ---------------- STATUS CODE ----------------
        status_match = re.search(status_regex, log)

        if status_match:

            status_codes.append(status_match.group(1))

        # ---------------- USER AGENT ----------------
        ua_match = re.search(ua_regex, log)

        if ua_match:

            user_agents.append(ua_match.group(1))

        # ---------------- THREAT PROCESSING ----------------
        if threat == "Normal":

            normal += 1

        else:

            suspicious += 1

            attacks.append(threat)

            severity_counter["Medium"] += 1

            for ip in found_ips:

                suspicious_ip_counter[ip] = (
                    suspicious_ip_counter.get(ip, 0) + 1
                )

        table.append({
            "Log": log,
            "Threat": threat
        })

    df = pd.DataFrame(table)

    attack_freq = dict(Counter(attacks))

    ip_freq = dict(Counter(ips))

    top_ips = dict(
        sorted(
            ip_freq.items(),
            key=lambda x: x[1],
            reverse=True
        )[:5]
    )

    high_risk_ips = dict(
        sorted(
            suspicious_ip_counter.items(),
            key=lambda x: x[1],
            reverse=True
        )[:5]
    )

    endpoint_freq = dict(
        Counter(endpoints).most_common(5)
    )

    method_freq = dict(
        Counter(methods)
    )

    status_freq = dict(
        Counter(status_codes)
    )

    ua_freq = dict(
        Counter(user_agents).most_common(3)
    )

    most_common_attack = (
        max(attack_freq, key=attack_freq.get)
        if attack_freq
        else "No attacks detected"
    )

    unique_ips = len(set(ips))

    suspicious_percentage = (
        round((suspicious / len(logs)) * 100, 2)
        if logs else 0
    )

    return (
        df,
        normal,
        suspicious,
        attack_freq,
        top_ips,
        combined,
        high_risk_ips,
        most_common_attack,
        endpoint_freq,
        method_freq,
        status_freq,
        ua_freq,
        unique_ips,
        suspicious_percentage,
        severity_counter
    )


(
    df,
    normal_count,
    suspicious_count,
    attack_freq,
    top_ips,
    combined_logs,
    high_risk_ips,
    most_common_attack,
    endpoint_freq,
    method_freq,
    status_freq,
    ua_freq,
    unique_ips,
    suspicious_percentage,
    severity_counter
) = process_logs(logs)


# ---------------- METRICS ----------------
c1, c2, c3 = st.columns(3)

c1.metric("Total Logs", len(logs))
c2.metric("Normal Logs", normal_count)
c3.metric("Suspicious Logs", suspicious_count)


# ---------------- LOG TABLE ----------------
st.subheader(f"📜 Live Logs - {source.upper()}")

st.dataframe(
    df,
    use_container_width=True,
    height=350
)


# ---------------- RAG SYSTEM ----------------
st.subheader("📦 RAG System")

col1, col2 = st.columns(2)

with col1:

    if st.button("Index Logs"):

        add_logs(logs)

        st.session_state.rag_indexed = True

        print("\n========== VECTOR INDEXING ==========")
        print(f"LOGS INDEXED: {len(logs)}")

        st.success("Indexed!")

with col2:

    st.success(
        "Ready"
        if st.session_state.rag_indexed
        else "Not Indexed"
    )


# ---------------- RAG CHAT ----------------
question = st.text_input("Ask SOC Question")

analytics_keywords = [
    "summary",
    "statistics",
    "overall",
    "trend",
    "top attacks",
    "attack frequency",
    "high risk ip",
    "high risk ips",
    "top ip",
    "most common",
    "analytics",
    "report",
    "dashboard",
    "metrics"
]

is_analytics_query = any(
    keyword in question.lower()
    for keyword in analytics_keywords
) if question else False


if question and st.session_state.rag_indexed:

    # ==================================================
    # ANALYTICS MODE
    # ==================================================
    if is_analytics_query:

        print("\n========== ANALYTICS MODE ==========")

        analytics_data = f"""
SOURCE:
{source}

==================================================
CORE METRICS
==================================================

Total Logs: {len(logs)}
Normal Logs: {normal_count}
Suspicious Logs: {suspicious_count}
Suspicious Percentage: {suspicious_percentage}%

==================================================
ATTACK ANALYTICS
==================================================

Attack Frequency:
{attack_freq}

Most Common Attack:
{most_common_attack}

Severity Distribution:
{severity_counter}

==================================================
IP ANALYTICS
==================================================

Top IPs:
{top_ips}

High Risk IPs:
{high_risk_ips}

Unique IP Count:
{unique_ips}

==================================================
REQUEST ANALYTICS
==================================================

HTTP Methods:
{method_freq}

Top Endpoints:
{endpoint_freq}

HTTP Status Codes:
{status_freq}

==================================================
USER AGENT ANALYTICS
==================================================

Top User Agents:
{ua_freq}
"""

        print("ANALYTICS DATA SENT TO LLM")

        analytics_prompt = f"""
You are a Senior SOC Analyst.

STRICT RULES:
- ONLY use provided analytics
- NEVER hallucinate
- NEVER invent attacks
- NEVER invent IPs
- NEVER invent numbers
- Use professional SOC language

QUESTION:
{question}

==================================================
ANALYTICS DATA
==================================================

{analytics_data}

==================================================
OUTPUT FORMAT
==================================================

SUMMARY:
STATISTICS:
TOP ATTACKS:
HIGH RISK IPS:
OBSERVATIONS:
RECOMMENDATIONS:
"""

        st.session_state.rag_answer = analyze_logs(
            analytics_prompt
        )

    # ==================================================
    # NORMAL TOP-K RAG MODE
    # ==================================================
    else:

        print("\n========== TOP-K RAG MODE ==========")

        results = query_logs(question)

        print(f"TOP-K RESULTS SENT: {len(results)}")

        if not results:

            st.session_state.rag_answer = (
                "No matching evidence found in indexed logs."
            )

        else:

            context = "\n\n".join([
                f"LOG: {r}" for r in results
            ])

            analytics_context = f"""
SYSTEM ANALYTICS:

Total Logs: {len(logs)}
Normal Logs: {normal_count}
Suspicious Logs: {suspicious_count}

Attack Frequency:
{attack_freq}

Top IP Addresses:
{top_ips}

High Risk IP Addresses:
{high_risk_ips}

Most Common Attack:
{most_common_attack}
"""

            prompt = f"""
You are a STRICT SOC forensic investigator.

ABSOLUTE RULES:
- ONLY use provided evidence
- NEVER invent IPs
- NEVER invent timestamps
- NEVER invent attacks
- NEVER hallucinate

==================================================
SYSTEM ANALYTICS
==================================================

{analytics_context}

==================================================
RETRIEVED EVIDENCE
==================================================

{context}

==================================================
QUESTION
==================================================

{question}

==================================================
OUTPUT FORMAT
==================================================

ANSWER:
EVIDENCE:
CONFIDENCE:
"""

            st.session_state.rag_answer = analyze_logs(
                prompt
            )

st.text_area(
    "RAG Analysis",
    st.session_state.rag_answer,
    height=250
)


# ---------------- AI ANALYSIS ----------------
st.subheader("🤖 AI Security Analysis")

if st.button("Run AI Analysis"):

    print("\n========== AI ANALYSIS ==========")
    print(f"LOGS USED FOR AI ANALYSIS: {len(combined_logs)}")

    structured_input = f"""
SOURCE: {source}

SUMMARY METRICS:
Total Logs: {len(logs)}
Normal Logs: {normal_count}
Suspicious Logs: {suspicious_count}

ATTACK FREQUENCY:
{attack_freq}

TOP IP ADDRESSES:
{top_ips}

HIGH RISK IPS:
{high_risk_ips}

MOST COMMON ATTACK:
{most_common_attack}

TOP ENDPOINTS:
{endpoint_freq}

STATUS CODES:
{status_freq}
"""

    prompt = f"""
You are a Senior SOC Analyst.

RULES:
- Use ONLY given structured data
- DO NOT hallucinate
- Mention ONLY detected attacks
- Keep analysis concise and professional

FORMAT:

# SECURITY ANALYSIS REPORT

## Summary
## Attack Patterns
## Severity Breakdown
## IP Analysis
## Endpoint Analysis
## Observations
## Recommendations

DATA:
{structured_input}
"""

    st.session_state.ai_answer = analyze_logs(prompt)


# ---------------- FINAL REPORT ----------------
if st.session_state.ai_answer:

    final_report = f"""
🛡️ AI SECURITY ANALYSIS REPORT ({source.upper()})

{st.session_state.ai_answer}

================ SYSTEM METRICS ================

SUMMARY:
Total Logs: {len(logs)}
Normal Logs: {normal_count}
Suspicious Logs: {suspicious_count}

ATTACK FREQUENCY:
{attack_freq}

TOP IP ADDRESSES:
{top_ips}

HIGH RISK IPS:
{high_risk_ips}

MOST COMMON ATTACK:
{most_common_attack}
"""

    st.subheader("📊 Final SOC Intelligence Report")

    st.text_area(
        "Report",
        value=final_report,
        height=500
    )

    st.download_button(
        "⬇️ Download Report",
        data=final_report,
        file_name=f"soc_report_{source}.txt",
        mime="text/plain"
    )