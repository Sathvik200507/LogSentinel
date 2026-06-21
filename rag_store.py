import faiss
import numpy as np
import streamlit as st
from sentence_transformers import SentenceTransformer


@st.cache_resource
def load_model():
    return SentenceTransformer("all-MiniLM-L6-v2")


model = load_model()


def build_faiss(logs):
    embeddings = model.encode(logs).astype("float32")
    index = faiss.IndexFlatL2(embeddings.shape[1])
    index.add(embeddings)
    return index


def search_logs(question, index, logs, top_k=5):
    q_emb = model.encode([question]).astype("float32")
    _, ids = index.search(q_emb, top_k)
    return [logs[i] for i in ids[0] if i < len(logs)]