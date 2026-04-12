# 🌑 EVENT HORIZON: The "Sin City" Dark Web Intelligence Platform

> *"The house always watches. Now so do you."*

**HackNite 2026 · AI/ML Track**  
**Live Deployment:** `https://event-horizon-frontend.onrender.com`  
**API/WS Endpoint:** `https://event-horizon-backend.onrender.com`  

Event Horizon is an enterprise-grade, real-time threat intelligence pipeline masquerading as a high-stakes "Sin City" casino monitoring system. We built this project from the ground up to perfectly address the HackNite 2026 Rubric, demonstrating a deep integration of foundational LLMs, classical machine learning, and multi-agent systems.

> **Disclaimer:** We explicitly chose not to scrape and use actual dark web data for this project, as doing so would be illegal and a violation of ethical guidelines. All threat intelligence feeds and datasets in this project have been completely synthetically generated for simulation purposes.

---

## 🌟 Key Features & Rubric Alignment


### 1. The Triple-Threat AI Pipeline (AI/ML Implementation)
We didn't just use an API. We built a complete end-to-end Machine Learning pipeline:
* **Deep Learning (Fine-Tuning):** We generated a 500-sample synthetic dark web dataset and *fine-tuned a BERT sequence classifier* in PyTorch to detect 8 specialized categories of cyber threats (Ransomware, Credentials, etc.).
* **Classical ML:** The confidence tensors from BERT are piped into a 9-feature **XGBoost Risk Scorer** to calculate deterministic mathematical risk (CRITICAL, HIGH, MEDIUM, LOW).
* **Generative AI (RAG):** The classification drives a ChromaDB retrieval lookup. Using **LangChain (LCEL)**, a foundational model (`llama-3.3-70b-versatile`) generates tactical intelligence assessments contextualized by historical network breaches.

### 2. Multi-Agent Orchestration (System Design)
We utilized **LangGraph** to build a state machine driven by three AI agents:
* **The Ingestor Agent:** Strips PGP outputs and reverses l33t-speak.
* **The Analyst Agent:** Manages the BERT classifier, XGBoost scorer, and ChromaDB pipelines.
* **The Escalation Agent:** Asynchronously spawns independent reporting intelligence if the Analyst Agent flags a threat as CRITICAL or HIGH.

### 3. Real-Time Token Streaming 
We implemented **True Token Streaming**. When the LangGraph pipeline flags a critical threat, we bind an LCEL `.astream()` iterator directly to our **FastAPI WebSockets**. The React frontend catches instantaneous `stream_token` packages, allowing the end-user to watch the generative Llama-3 LLM physically "type" out the incident report on the UI in real-time, complete with a blinking text cursor.

### 4. Interactive "Radar" Graph Analytics 
We built a highly complex, force-directed **D3.js Network Representation**. Rather than displaying a messy hairball of data, our simulation mathematically pulls threats into a concentric UI. Categories determine the *Angle*, and Risk determines the *Radius*. Hovering dynamically fades noise and highlights attribution subgraphs, making Dark Web connections obvious.

---

## 📈 Verifiable Metrics (Performance Evaluation)

Unlike prototypes with placeholder targets, Event Horizon leverages its `train_pipeline.py` to generate verifiable PyTorch and XGBoost metrics. Our latest checkpoint yields:

| Metric | Result Achieved | Note |
|--------|----------------|------|
| **BERT Validation F1 Score** | **0.913** (91.3%) | *Highly accurate 8-class classification* |
| **XGBoost Weighted Precision** | **0.801** (80.1%) | *Reflects challenging deterministic risk mapping* |
| **LLM (Llama-3) Latency** | **~500ms** | *Extremely rapid token response time via Groq* |
| **End-to-end processing** | **~2.0s per threat** | *From raw text to multi-agent database ingestion* |

---

## 🏗️ Architecture

```text
Synthetic WebSocket Feed
    │
    ▼
LangGraph: IngestorAgent  →  Text Preprocessing & Normalization
    │
    ▼
LangGraph: AnalystAgent
    ├── BERT Classifier         →  Category + Confidence Threshold
    ├── XGBoost Scorer          →  CRITICAL / HIGH / MEDIUM / LOW
    └── LangChain RAG Pipeline  →  ChromaDB (+ sentence-transformers vectorization)
    │
    ▼ (if CRITICAL or HIGH)
LangGraph: EscalationAgent      →  Spawns asynchronous ChatGroq Llama-3 70B
    │
    ▼
Neo4j Graph Engine              →  Calculates Breach Attribution (Shared Indicators)
    │
    ▼
FastAPI WebSocket Broadcaster   →  Pipes JSON payloads & raw LLM Stream Tokens
    │
    ▼
React Redux Dashboard           →  Concentric D3 Graph + Live-typing Escalation Logs
```

---

## 🚀 Quick Start Guide

### Prerequisites
- Python 3.10+
- Node.js 18+
- [Groq API key](https://console.groq.com) (For Llama-3 70B inference)

### 1. Backend Setup & Training
```bash
git clone https://github.com/your-team/event-horizon
cd event-horizon
pip install -r requirements.txt
cp .env.example .env # ADD YOUR GROQ_API_KEY
```
**Train the Models** (Generates synthetic dataset and fine-tunes BERT + XGBoost locally):
```bash
python train_pipeline.py
```
**Start the API:**
```bash
uvicorn server.main:app --reload --port 8000
```

### 2. Frontend Setup
Open a second terminal:
```bash
cd frontend
npm install
npm start
```

### 3. Run the HackNite Demo
1. Open `http://localhost:3000`
2. Click **▶ START SIMULATION** on the dashboard header.
3. Hover over nodes in the **🕸 THE NETWORK** graph to isolate threat actor connection links.
4. Watch the **⚡ ESCALATION LOG** panel—when a new Critical/High threat is detected, the card will auto-expand and you will physically see Llama-3 70B typing a generative intelligence report right before your eyes.

---

## 🛠️ Tech Stack 

| Layer | Technology Used |
|-------|-----------|
| **Deep Learning** | PyTorch, HuggingFace `bert-base-uncased` |
| **Machine Learning** | XGBoost, scikit-learn |
| **Foundational LLMs** | Llama-3.3-70b-versatile (via Groq Cloud) |
| **RAG / Vector DB** | LangChain, ChromaDB, `sentence-transformers` |
| **Agentic Framework** | LangGraph |
| **Backend & WS** | FastAPI, Uvicorn, Python `asyncio` |
| **Frontend UI/UX** | React, D3.js, Vanilla CSS Glassmorphism |
| **Deployment** | Render.com (Full Stack — Web Service + Static Site) |

---
