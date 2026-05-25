import faiss
import numpy as np
from sentence_transformers import SentenceTransformer

# ---------------- MODEL ----------------
model = SentenceTransformer("all-MiniLM-L6-v2")

# ---------------- STORAGE ----------------
log_store = []

# embedding dimension = 384
index = faiss.IndexFlatL2(384)


# ---------------- ADD LOGS ----------------
def add_logs(logs):

    global log_store, index

    new_logs = []

    existing = set(log_store)

    for log in logs:

        clean = log.strip()

        if clean and clean not in existing:
            new_logs.append(clean)

    if not new_logs:
        return

    log_store.extend(new_logs)

    embeddings = model.encode(new_logs)

    embeddings = np.array(embeddings).astype("float32")

    index.add(embeddings)


# ---------------- QUERY LOGS ----------------
def query_logs(query, k=25):

    global log_store, index

    if len(log_store) == 0:
        return []

    query_lower = query.lower()

    # ==================================================
    # HIGH RISK IP / SUSPICIOUS IP ANALYSIS
    # ==================================================
    if (
        "high risk ip" in query_lower
        or "suspicious ip" in query_lower
        or "top attacker" in query_lower
        or "malicious ip" in query_lower
        or "attacker ip" in query_lower
    ):

        ip_counter = {}

        ip_regex = r"(\d+\.\d+\.\d+\.\d+)"

        suspicious_keywords = [
            "sql",
            "xss",
            "union",
            "select",
            "drop",
            "<script>",
            "../",
            "phpmyadmin",
            "scanner",
            "attack",
            "admin"
        ]

        for log in log_store:

            lower = log.lower()

            score = 0

            for keyword in suspicious_keywords:

                if keyword in lower:
                    score += 1

            if score > 0:

                ips = re.findall(ip_regex, log)

                for ip in ips:

                    ip_counter[ip] = ip_counter.get(ip, 0) + score

        if not ip_counter:
            return ["No suspicious IP activity found in logs."]

        sorted_ips = sorted(
            ip_counter.items(),
            key=lambda x: x[1],
            reverse=True
        )

        results = []

        for ip, score in sorted_ips[:5]:

            matching_logs = []

            for log in log_store:

                if ip in log:
                    matching_logs.append(log)

            evidence = "\n".join(matching_logs[:3])

            results.append(
                f"""
High Risk IP: {ip}
Risk Score: {score}

Evidence:
{evidence}
"""
            )

        return results

    # ==================================================
    # NORMAL VECTOR SEARCH
    # ==================================================
    query_embedding = model.encode([query])

    query_embedding = np.array(query_embedding).astype("float32")

    distances, indices = index.search(
        query_embedding,
        min(k, len(log_store))
    )

    results = []

    for idx in indices[0]:

        if 0 <= idx < len(log_store):

            results.append(log_store[idx])

    return results