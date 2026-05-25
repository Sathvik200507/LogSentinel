import faiss
import numpy as np
from sentence_transformers import SentenceTransformer

# Load embedding model
model = SentenceTransformer('all-MiniLM-L6-v2')

dimension = 384  # embedding size

# FAISS index
index = faiss.IndexFlatL2(dimension)

# Store original logs
incident_memory = []


def get_embedding(text):
    return model.encode([text])[0].astype('float32')


def add_incident(log):
    global index, incident_memory

    vec = get_embedding(log)

    index.add(np.array([vec]))
    incident_memory.append(log)


def search_similar(log, k=3):
    if len(incident_memory) == 0:
        return []

    vec = get_embedding(log)

    D, I = index.search(np.array([vec]), k)

    results = []
    for i in I[0]:
        if i < len(incident_memory):
            results.append(incident_memory[i])

    return results