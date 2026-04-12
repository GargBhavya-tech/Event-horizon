"""
rag/pipeline.py — LangChain RAG chain using ChromaDB + Groq (Llama 3).
"""
import os
import time
from typing import Optional
from dotenv import load_dotenv

load_dotenv()
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")

ASSESSMENT_PROMPT_TEMPLATE = """You are a senior threat intelligence analyst working in a Security Operations Center.

HISTORICAL SIMILAR THREATS (context from intelligence database):
{context}

NEW THREAT TO ANALYZE:
{question}

Provide a structured intelligence assessment. Use EXACTLY these labels:
Actor Profile: [one sentence about likely actor type and sophistication]
Impact Radius: [which sectors or organizations are at risk]
Confidence: [LOW / MEDIUM / HIGH]
Recommended Action: [one concrete immediate response]
Novelty Score: [1-10 integer, how new is this threat pattern]

Be concise. Do not add preamble or explanation. Output only the 5 labeled lines."""


class ThreatRAGPipeline:
    """
    Full RAG pipeline:
    1. Embed new threat with sentence-transformers
    2. Retrieve top-5 similar from ChromaDB
    3. Feed to Groq/Llama3 for structured assessment
    4. Store new threat embedding for future retrieval
    """

    def __init__(self, chroma_dir: str = './chroma_db', seed_data_path: Optional[str] = None):
        self._init_embeddings()
        self._init_vectorstore(chroma_dir, seed_data_path)
        self._init_llm()
        self._latencies = []

    def _init_embeddings(self):
        try:
            from sentence_transformers import SentenceTransformer
            self._st_model = SentenceTransformer('all-MiniLM-L6-v2')
            self._use_st = True
            print("[RAG] Loaded sentence-transformers embeddings")
        except ImportError:
            print("[RAG] sentence-transformers not installed, using simple TF-IDF fallback")
            self._use_st = False
            self._st_model = None

    def _init_vectorstore(self, chroma_dir: str, seed_data_path: Optional[str]):
        try:
            import chromadb
            self._chroma_client = chromadb.PersistentClient(path=chroma_dir)
            self._collection = self._chroma_client.get_or_create_collection(
                name="threat_history",
                metadata={"hnsw:space": "cosine"}
            )
            if self._collection.count() == 0 and seed_data_path:
                self._seed_collection(seed_data_path)
            print(f"[RAG] ChromaDB ready — {self._collection.count()} docs")
        except ImportError:
            print("[RAG] chromadb not installed — RAG disabled")
            self._chroma_client = None
            self._collection = None

    def _seed_collection(self, data_path: str):
        """Pre-populate ChromaDB with training data for retrieval."""
        import json
        with open(data_path) as f:
            samples = json.load(f)

        # Seed first 100 samples as historical context
        texts, ids, metas = [], [], []
        for i, s in enumerate(samples[:100]):
            texts.append(s['text'])
            ids.append(f"seed_{i}")
            metas.append({
                'category': s['category'],
                'risk_tier': s['risk_tier'],
                'actor': s.get('actor_pseudonym', 'unknown'),
            })

        if self._use_st and self._st_model:
            embeddings = self._st_model.encode(texts).tolist()
            self._collection.add(documents=texts, embeddings=embeddings, ids=ids, metadatas=metas)
        else:
            self._collection.add(documents=texts, ids=ids, metadatas=metas)
        print(f"[RAG] Seeded {len(texts)} historical threats into ChromaDB")

    def _init_llm(self):
        self._groq_available = False
        if not GROQ_API_KEY:
            print("[RAG] No GROQ_API_KEY — LLM assessments will use template fallback")
            return
        try:
            from langchain_groq import ChatGroq
            self._llm = ChatGroq(
                model="llama-3.3-70b-versatile",
                api_key=GROQ_API_KEY,
                temperature=0.3,
                max_tokens=150
            )
            self._groq_available = True
            print("[RAG] LangChain ChatGroq LLM ready")
        except ImportError:
            print("[RAG] langchain-groq package not installed — using fallback")

    def _embed(self, text: str) -> list:
        if self._use_st and self._st_model:
            return self._st_model.encode([text])[0].tolist()
        return []

    def _retrieve_similar(self, text: str, n: int = 5) -> list[dict]:
        if self._collection is None:
            return []
        try:
            embedding = self._embed(text)
            if embedding:
                results = self._collection.query(
                    query_embeddings=[embedding], n_results=min(n, self._collection.count())
                )
            else:
                results = self._collection.query(
                    query_texts=[text], n_results=min(n, self._collection.count())
                )
            docs = results.get('documents', [[]])[0]
            metas = results.get('metadatas', [[]])[0]
            return [{'text': d, 'meta': m} for d, m in zip(docs, metas)]
        except Exception as e:
            print(f"[RAG] Retrieval error: {e}")
            return []

    def _call_llm(self, threat_text: str, context: str) -> str:
        if not self._groq_available:
            return self._fallback_assessment(threat_text)

        try:
            from langchain_core.prompts import PromptTemplate
            t0 = time.time()
            
            prompt = PromptTemplate.from_template(ASSESSMENT_PROMPT_TEMPLATE)
            # Create a simple LangChain pipeline (LCEL)
            chain = prompt | self._llm
            response = chain.invoke({"context": context, "question": threat_text})
            
            latency = (time.time() - t0) * 1000
            self._latencies.append(latency)
            
            print(f"\n[AI PIPELINE] ✅ Successfully received Llama-3 Output ({(latency):.1f}ms):")
            print(f"------------\n{response.content.strip()}\n------------\n")
            
            return response.content.strip()
        except Exception as e:
            print(f"[RAG] LangChain LLM error: {e}")
            return self._fallback_assessment(threat_text)

    def _fallback_assessment(self, text: str) -> str:
        """Rule-based fallback when LLM unavailable."""
        text_lower = text.lower()
        if any(w in text_lower for w in ['ransomware', 'encrypt', 'ransom']):
            actor = "Sophisticated ransomware operator with RaaS capabilities"
            impact = "Enterprise organizations across all sectors"
            action = "Isolate affected network segments and engage IR team"
        elif any(w in text_lower for w in ['zero-day', '0day', 'exploit', 'cve']):
            actor = "Nation-state or advanced threat actor with exploit development capability"
            impact = "Organizations running vulnerable software versions"
            action = "Implement emergency patching and IDS signature updates"
        elif any(w in text_lower for w in ['credential', 'dump', 'password', 'accounts']):
            actor = "Financially motivated credential broker"
            impact = "Users and organizations whose credentials were compromised"
            action = "Force password resets and enable MFA across affected systems"
        else:
            actor = "Unknown threat actor with moderate sophistication"
            impact = "Targeted sector organizations"
            action = "Monitor for indicators of compromise and update threat feeds"

        return (
            f"Actor Profile: {actor}\n"
            f"Impact Radius: {impact}\n"
            f"Confidence: MEDIUM\n"
            f"Recommended Action: {action}\n"
            f"Novelty Score: 5"
        )

    def store_threat(self, threat_id: str, text: str, metadata: dict):
        """Add a processed threat to the vector store."""
        if self._collection is None:
            return
        try:
            embedding = self._embed(text)
            if embedding:
                self._collection.add(
                    documents=[text], embeddings=[embedding],
                    ids=[threat_id], metadatas=[metadata]
                )
            else:
                self._collection.add(documents=[text], ids=[threat_id], metadatas=[metadata])
        except Exception as e:
            print(f"[RAG] Store error: {e}")

    def assess(self, threat_id: str, threat_text: str, metadata: dict) -> dict:
        """Full RAG assessment: retrieve → augment → generate."""
        similar = self._retrieve_similar(threat_text)
        similarity_count = len(similar)

        if similar:
            context_parts = []
            for i, s in enumerate(similar[:3], 1):
                meta_str = f"[{s['meta'].get('category','?').upper()} | {s['meta'].get('risk_tier','?')}]"
                context_parts.append(f"{i}. {meta_str} {s['text'][:200]}...")
            context = "\n".join(context_parts)
        else:
            context = "No historical threats found in database."

        assessment_text = self._call_llm(threat_text, context)

        # Store this threat for future retrieval
        self.store_threat(threat_id, threat_text, metadata)

        avg_latency = sum(self._latencies[-10:]) / max(len(self._latencies[-10:]), 1)

        return {
            'assessment': assessment_text,
            'similar_count': similarity_count,
            'similar_threats': [
                {'category': s['meta'].get('category'), 'risk': s['meta'].get('risk_tier')}
                for s in similar
            ],
            'avg_llm_latency_ms': round(avg_latency, 1),
        }

    def get_metrics(self) -> dict:
        return {
            'collection_size': self._collection.count() if self._collection else 0,
            'avg_latency_ms': round(sum(self._latencies) / max(len(self._latencies), 1), 1),
            'total_assessments': len(self._latencies),
        }
