from collections import Counter

import pandas as pd
import streamlit as st

from detector import detect_threat
from rag_store import build_faiss, search_logs
from ai_analysis import ask_llm


LOG_SOURCES = {
    "apache": r"C:\xampp\apache\logs\access.log",
}

TOP_N_LOGS = 150
TOP_K = 5


def read_logs(file_path):
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        return [line.strip() for line in f.readlines()[-TOP_N_LOGS:] if line.strip()]


def build_table(logs):
    return pd.DataFrame({
        "Log": logs,
        "Threat": [detect_threat(log) for log in logs]
    })


def get_metrics(df):
    total = len(df)
    normal = len(df[df["Threat"] == "Normal"])
    suspicious = total - normal

    attack_freq = dict(Counter(
        threat for threat in df["Threat"] if threat != "Normal"
    ))

    return total, normal, suspicious, attack_freq


st.set_page_config(page_title="AI SOC Dashboard", layout="wide")

st.title("AI SOC + Hybrid Incident Intelligence System")
st.caption("Log Analysis + Rule-Based Detection + FAISS + LLM")

source = st.selectbox("Select Log Source", ["apache", "firewall", "auth"])

if "logs" not in st.session_state:
    st.session_state.logs = []

if "df" not in st.session_state:
    st.session_state.df = pd.DataFrame()

if "index" not in st.session_state:
    st.session_state.index = None

if "rag_answer" not in st.session_state:
    st.session_state.rag_answer = ""

if "rag_indexed" not in st.session_state:
    st.session_state.rag_indexed = False


if st.button("Load Logs"):
    try:
        st.session_state.logs = read_logs(LOG_SOURCES[source])
        st.session_state.df = build_table(st.session_state.logs)
        st.session_state.index = None
        st.session_state.rag_answer = ""
        st.session_state.rag_indexed = False
        st.success("Logs loaded successfully")
    except Exception as e:
        st.error(f"Error loading logs: {e}")


if not st.session_state.df.empty:
    total_logs, normal_count, suspicious_count, attack_freq = get_metrics(
        st.session_state.df
    )

    c1, c2, c3 = st.columns(3)

    c1.metric("Total Logs", total_logs)
    c2.metric("Normal Logs", normal_count)
    c3.metric("Suspicious Logs", suspicious_count)

    st.subheader(f"Live Logs - {source.upper()}")

    st.dataframe(
        st.session_state.df,
        use_container_width=True,
        height=350
    )

    st.subheader("RAG System")

    col1, col2 = st.columns(2)

    with col1:
        if st.button("Index Logs"):
            st.session_state.index = build_faiss(st.session_state.logs)
            st.session_state.rag_indexed = True
            st.success("Indexed!")

    with col2:
        st.success(
            "Ready"
            if st.session_state.rag_indexed
            else "Not Indexed"
        )

    question = st.text_input("Ask SOC Question")

    if st.button("Ask"):
        if not st.session_state.rag_indexed:
            st.warning("Index logs first")
        elif not question.strip():
            st.warning("Enter a question")
        else:
            top_logs = search_logs(
                question,
                st.session_state.index,
                st.session_state.logs,
                TOP_K
            )

            prompt = f"""
You are a STRICT SOC forensic investigator.

ABSOLUTE RULES:
- ONLY use provided evidence
- NEVER invent IPs
- NEVER invent timestamps
- NEVER invent attacks
- NEVER hallucinate
- For count or statistics questions, use system analytics
- For evidence-based questions, use retrieved logs
- Answer like a hybrid rule-based + RAG SOC system

==================================================
SYSTEM ANALYTICS
==================================================

Source: {source}

Total Logs: {total_logs}
Normal Logs: {normal_count}
Suspicious Logs: {suspicious_count}

Attack Frequency:
{attack_freq}

==================================================
RETRIEVED EVIDENCE
==================================================

{top_logs}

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

            st.session_state.rag_answer = ask_llm(prompt)

    st.text_area(
        "RAG Analysis",
        st.session_state.rag_answer,
        height=250
    )

else:
    st.info("Select a log source and load logs.")