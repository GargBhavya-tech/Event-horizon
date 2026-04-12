"""
server/main.py — FastAPI backend with WebSocket live feed.
"""
import asyncio
import json
import os
import time
import uuid
from collections import defaultdict
from typing import Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# ── App setup ────────────────────────────────────────────────────────────────

app = FastAPI(title="Event Horizon API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Global state ─────────────────────────────────────────────────────────────

class AppState:
    classifier = None
    scorer = None
    rag = None
    graph = None
    pipeline = None
    feed_running = False
    feed_task: Optional[asyncio.Task] = None
    connected_clients: list[WebSocket] = []
    threat_store: list[dict] = []
    metrics = defaultdict(float)
    metrics['total_processed'] = 0
    metrics['critical_count'] = 0
    metrics['high_count'] = 0
    metrics['start_time'] = time.time()

state = AppState()

# ── Startup ──────────────────────────────────────────────────────────────────

@app.on_event("startup")
async def startup():
    print("[Server] Initializing components in background...")
    # Run the heavy loading in a background task so the server opens its port immediately
    asyncio.create_task(initialize_components())

async def initialize_components():
    from ml.classifier import ThreatClassifier
    from ml.scorer import RiskScorer
    from rag.pipeline import ThreatRAGPipeline
    from graph.neo4j_engine import ThreatGraphEngine
    from agents.graph import build_agent_pipeline
    from pathlib import Path

    root_dir = Path(__file__).resolve().parent.parent

    state.classifier = ThreatClassifier()
    state.scorer = RiskScorer()
    state.rag = ThreatRAGPipeline(seed_data_path=str(root_dir / 'Synthethicdata' / 'train_split.json'))
    state.graph = ThreatGraphEngine()
    state.pipeline = build_agent_pipeline(state.classifier, state.scorer, state.rag, state.graph)

    print("[Server] All AI components loaded and ready")


@app.on_event("shutdown")
async def shutdown():
    if state.feed_task:
        state.feed_task.cancel()
    state.graph.close()

# ── WebSocket ────────────────────────────────────────────────────────────────

@app.websocket("/ws/live")
async def live_feed(websocket: WebSocket):
    await websocket.accept()
    state.connected_clients.append(websocket)
    print(f"[WS] Client connected. Total: {len(state.connected_clients)}")
    try:
        # Send current threat store immediately on connect
        if state.threat_store:
            await websocket.send_text(json.dumps({
                "type": "history",
                "threats": state.threat_store[-20:],
                "graph": state.graph.get_graph_snapshot(),
            }))
        while True:
            await asyncio.sleep(30)  # Keep-alive ping
            await websocket.send_text(json.dumps({"type": "ping"}))
    except WebSocketDisconnect:
        state.connected_clients.remove(websocket)
        print(f"[WS] Client disconnected. Total: {len(state.connected_clients)}")
    except Exception:
        if websocket in state.connected_clients:
            state.connected_clients.remove(websocket)


async def broadcast(event: dict):
    dead = []
    for client in state.connected_clients:
        try:
            await client.send_text(json.dumps(event))
        except Exception:
            dead.append(client)
    for d in dead:
        if d in state.connected_clients:
            state.connected_clients.remove(d)

# ── Simulation feed ──────────────────────────────────────────────────────────

async def run_feed():
    from pathlib import Path
    root_dir = Path(__file__).resolve().parent.parent
    with open(root_dir / 'Synthethicdata' / 'synthetic_feed.json') as f:
        dataset = json.load(f)

    print(f"[Feed] Starting — {len(dataset)} posts to process")
    for post in dataset:
        if not state.feed_running:
            break
        try:
            # Run through agent pipeline
            agent_input = {
                'id': post.get('id', str(uuid.uuid4())[:8]),
                'raw_text': post['text'],
                'actor_pseudonym': post.get('actor_pseudonym', 'unknown'),
                'org_type': post.get('org_type', 'unknown'),
                'data_type': post.get('data_type', 'unknown'),
                'timestamp': post.get('timestamp', ''),
                'preprocessed_text': '',
                'bert_result': None,
                'risk_result': None,
                'rag_assessment': None,
                'graph_updated': False,
                'escalated': False,
                'final_report': None,
                'processing_time_ms': 0.0,
                'error': None,
            }

            result = state.pipeline.invoke(agent_input)

            # Build event payload
            bert = result.get('bert_result') or {}
            risk = result.get('risk_result') or {}
            rag = result.get('rag_assessment') or {}

            threat_event = {
                'id': result['id'],
                'category': bert.get('category', 'unknown'),
                'risk_tier': risk.get('risk_tier', 'MEDIUM'),
                'confidence': round(bert.get('confidence', 0.5), 3),
                'risk_score': round(risk.get('risk_score', 0.5), 3),
                'actor': result.get('actor_pseudonym', 'unknown'),
                'org_type': result.get('org_type', ''),
                'data_type': result.get('data_type', ''),
                'timestamp': result.get('timestamp', ''),
                'summary': result.get('preprocessed_text', '')[:200],
                'assessment': rag.get('assessment', ''),
                'similar_count': rag.get('similar_count', 0),
                'escalated': result.get('escalated', False),
                'report': result.get('final_report', ''),
                'processing_ms': round(result.get('processing_time_ms', 0), 1),
                'tier_probs': risk.get('tier_probs', {}),
            }

            state.threat_store.append(threat_event)
            if len(state.threat_store) > 500:
                state.threat_store = state.threat_store[-500:]

            # Update metrics
            state.metrics['total_processed'] += 1
            if risk.get('risk_tier') == 'CRITICAL':
                state.metrics['critical_count'] += 1
            elif risk.get('risk_tier') == 'HIGH':
                state.metrics['high_count'] += 1

            await broadcast({
                'type': 'new_threat',
                'threat': threat_event,
                'graph': state.graph.get_graph_snapshot(limit=60),
                'metrics': _build_metrics(),
            })

            if result.get('escalated'):
                api_key = os.getenv("GROQ_API_KEY", "")
                if api_key:
                    try:
                        from langchain_groq import ChatGroq
                        from langchain_core.messages import HumanMessage
                        
                        stream_llm = ChatGroq(model="llama-3.3-70b-versatile", api_key=api_key, temperature=0.5, max_tokens=150)
                        prompt = f"Write a concise, professional 3-sentence incident escalation report for a {bert.get('category', 'unknown')} intelligence gathered on the dark web. The risk tier is {risk.get('risk_tier', 'HIGH')}. Do not include introductory text."
                        
                        threat_event['streamed_report'] = ""
                        async for chunk in stream_llm.astream([HumanMessage(content=prompt)]):
                            threat_event['streamed_report'] += chunk.content
                            await broadcast({
                                'type': 'stream_token',
                                'id': threat_event['id'],
                                'chunk': chunk.content
                            })
                    except Exception as e:
                        print(f"[Feed] Streaming Error: {e}")

        except Exception as e:
            print(f"[Feed] Error processing post {post.get('id')}: {e}")

        await asyncio.sleep(2.0)  # 1 post every 2 seconds

    state.feed_running = False
    await broadcast({'type': 'feed_complete', 'total': len(dataset)})
    print("[Feed] Complete")


def _build_metrics() -> dict:
    elapsed = time.time() - state.metrics['start_time']
    total = int(state.metrics['total_processed'])
    return {
        'total_processed': total,
        'critical_count': int(state.metrics['critical_count']),
        'high_count': int(state.metrics['high_count']),
        'throughput_per_min': round(total / max(elapsed / 60, 0.01), 1),
        'graph_stats': state.graph.get_stats(),
        'rag_metrics': state.rag.get_metrics(),
    }

# ── REST Endpoints ───────────────────────────────────────────────────────────

@app.post("/simulate/start")
async def start_simulation():
    if state.feed_running:
        return {"status": "already_running"}
    state.feed_running = True
    state.metrics['start_time'] = time.time()
    state.feed_task = asyncio.create_task(run_feed())
    return {"status": "started"}

@app.post("/simulate/pause")
async def pause_simulation():
    state.feed_running = False
    return {"status": "paused"}

@app.post("/simulate/reset")
async def reset_simulation():
    state.feed_running = False
    if state.feed_task:
        state.feed_task.cancel()
    state.threat_store.clear()
    state.metrics.clear()
    state.metrics['total_processed'] = 0
    state.metrics['critical_count'] = 0
    state.metrics['high_count'] = 0
    state.metrics['start_time'] = time.time()
    await broadcast({'type': 'reset'})
    return {"status": "reset"}

@app.get("/threats")
async def get_threats(
    risk_tier: Optional[str] = None,
    category: Optional[str] = None,
    limit: int = 50,
):
    threats = state.threat_store
    if risk_tier:
        threats = [t for t in threats if t['risk_tier'] == risk_tier.upper()]
    if category:
        threats = [t for t in threats if t['category'] == category.lower()]
    return {"threats": threats[-limit:], "total": len(threats)}

@app.get("/threat/{threat_id}")
async def get_threat(threat_id: str):
    for t in state.threat_store:
        if t['id'] == threat_id:
            return t
    raise HTTPException(status_code=404, detail="Threat not found")

@app.get("/graph")
async def get_graph(limit: int = 80):
    return state.graph.get_graph_snapshot(limit=limit)

@app.get("/metrics")
async def get_metrics():
    return _build_metrics()

@app.get("/health")
async def health():
    return {"status": "ok", "components": {
        "classifier": state.classifier is not None,
        "scorer": state.scorer is not None,
        "rag": state.rag is not None,
        "graph": state.graph is not None,
    }}

class IngestRequest(BaseModel):
    text: str
    actor_pseudonym: str = "manual_submission"
    org_type: str = "unknown"
    data_type: str = "unknown"

@app.post("/ingest")
async def manual_ingest(req: IngestRequest):
    """Manually ingest a single threat post."""
    agent_input = {
        'id': str(uuid.uuid4())[:8],
        'raw_text': req.text,
        'actor_pseudonym': req.actor_pseudonym,
        'org_type': req.org_type,
        'data_type': req.data_type,
        'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S'),
        'preprocessed_text': '',
        'bert_result': None,
        'risk_result': None,
        'rag_assessment': None,
        'graph_updated': False,
        'escalated': False,
        'final_report': None,
        'processing_time_ms': 0.0,
        'error': None,
    }
    result = state.pipeline.invoke(agent_input)
    bert = result.get('bert_result') or {}
    risk = result.get('risk_result') or {}
    rag = result.get('rag_assessment') or {}
    return {
        'id': result['id'],
        'category': bert.get('category'),
        'risk_tier': risk.get('risk_tier'),
        'confidence': bert.get('confidence'),
        'assessment': rag.get('assessment'),
        'escalated': result.get('escalated'),
    }
