"""
agents/graph.py — LangGraph multi-agent pipeline.
Three autonomous agents: Ingestor → Analyst → (conditional) Escalation
"""
import time
import uuid
from typing import TypedDict, Optional, Any


class AgentState(TypedDict):
    # Input
    id: str
    raw_text: str
    actor_pseudonym: str
    org_type: str
    data_type: str
    timestamp: str

    # Processing stages
    preprocessed_text: str
    bert_result: Optional[dict]
    risk_result: Optional[dict]
    rag_assessment: Optional[dict]

    # Outputs
    graph_updated: bool
    escalated: bool
    final_report: Optional[str]
    processing_time_ms: float
    error: Optional[str]


def build_agent_pipeline(classifier, scorer, rag_pipeline, graph_engine):
    """
    Build and return the LangGraph state machine.
    Falls back to a simple sequential pipeline if langgraph is not installed.
    """
    try:
        from langgraph.graph import StateGraph, END
        return _build_langgraph(classifier, scorer, rag_pipeline, graph_engine)
    except ImportError:
        print("[Agents] langgraph not installed — using sequential pipeline")
        return _SequentialPipeline(classifier, scorer, rag_pipeline, graph_engine)


def _build_langgraph(classifier, scorer, rag_pipeline, graph_engine):
    from langgraph.graph import StateGraph, END
    from ml.preprocessor import DarkWebPreprocessor

    preprocessor = DarkWebPreprocessor()

    # ── Node functions ──────────────────────────────────────────────────────

    def ingestor_node(state: AgentState) -> AgentState:
        """Preprocess raw text."""
        try:
            state['preprocessed_text'] = preprocessor.preprocess(state['raw_text'])
        except Exception as e:
            state['error'] = f"Preprocessor error: {e}"
            state['preprocessed_text'] = state['raw_text'].lower()
        return state

    def analyst_node(state: AgentState) -> AgentState:
        """Run BERT + XGBoost + RAG + graph ingestion."""
        t0 = time.time()
        try:
            # BERT classification
            state['bert_result'] = classifier.classify(state['preprocessed_text'])

            # RAG assessment (also gets similarity_count for XGBoost F9)
            state['rag_assessment'] = rag_pipeline.assess(
                threat_id=state['id'],
                threat_text=state['preprocessed_text'],
                metadata={
                    'category': state['bert_result']['category'],
                    'risk_tier': 'PENDING',
                    'actor': state.get('actor_pseudonym', 'unknown'),
                }
            )

            # XGBoost risk scoring (with similarity count as feature)
            similarity_count = state['rag_assessment'].get('similar_count', 0)
            state['risk_result'] = scorer.score(
                state['preprocessed_text'],
                state['bert_result'],
                similarity_count=similarity_count,
            )

            # Update graph
            graph_engine.ingest_threat(state)
            state['graph_updated'] = True

        except Exception as e:
            state['error'] = f"Analyst error: {e}"
            print(f"[Analyst] Error: {e}")
            # Safe defaults
            state.setdefault('bert_result', {'category': 'unknown', 'confidence': 0.5, 'all_probs': {}})
            state.setdefault('risk_result', {'risk_tier': 'MEDIUM', 'risk_score': 0.5, 'tier_probs': {}})
            state.setdefault('rag_assessment', {'assessment': 'Assessment unavailable.', 'similar_count': 0})
            state['graph_updated'] = False

        state['processing_time_ms'] = (time.time() - t0) * 1000
        return state

    def escalation_node(state: AgentState) -> AgentState:
        """Generate full intelligence report for CRITICAL/HIGH threats."""
        risk_tier = state['risk_result']['risk_tier']
        bert = state['bert_result']
        rag = state['rag_assessment']

        report = f"""╔══════════════════════════════════════╗
║     THREAT INTELLIGENCE REPORT       ║
╚══════════════════════════════════════╝

CLASSIFICATION : {bert['category'].upper().replace('_', '-')}
RISK TIER      : {risk_tier}
BERT CONFIDENCE: {bert['confidence']:.1%}
SIMILAR THREATS: {rag.get('similar_count', 0)} found in database
ACTOR          : {state.get('actor_pseudonym', 'Unknown')}
TIMESTAMP      : {state.get('timestamp', 'N/A')}

── INTELLIGENCE ASSESSMENT ─────────────
{rag.get('assessment', 'No assessment available.')}

── RECOMMENDED RESPONSE ────────────────
Immediate escalation required.
Engage SOC Tier-3 and threat hunting team.
Cross-reference with CTI feeds for IOCs.

Processing time: {state['processing_time_ms']:.0f}ms
"""
        state['final_report'] = report
        state['escalated'] = True
        return state

    def should_escalate(state: AgentState) -> str:
        risk_tier = state.get('risk_result', {}).get('risk_tier', 'LOW')
        if risk_tier in ('CRITICAL', 'HIGH'):
            return 'escalate'
        return 'archive'

    # ── Build graph ─────────────────────────────────────────────────────────

    workflow = StateGraph(AgentState)
    workflow.add_node('ingestor', ingestor_node)
    workflow.add_node('analyst', analyst_node)
    workflow.add_node('escalation', escalation_node)

    workflow.set_entry_point('ingestor')
    workflow.add_edge('ingestor', 'analyst')
    workflow.add_conditional_edges(
        'analyst',
        should_escalate,
        {'escalate': 'escalation', 'archive': END}
    )
    workflow.add_edge('escalation', END)

    app = workflow.compile()
    print("[Agents] LangGraph pipeline compiled")
    return app


class _SequentialPipeline:
    """Fallback sequential pipeline when langgraph is not installed."""

    def __init__(self, classifier, scorer, rag_pipeline, graph_engine):
        self.classifier = classifier
        self.scorer = scorer
        self.rag = rag_pipeline
        self.graph = graph_engine
        from ml.preprocessor import DarkWebPreprocessor
        self.preprocessor = DarkWebPreprocessor()

    def invoke(self, state: dict) -> dict:
        t0 = time.time()
        state.setdefault('id', str(uuid.uuid4())[:8])
        state.setdefault('graph_updated', False)
        state.setdefault('escalated', False)
        state.setdefault('error', None)

        # Ingestor
        state['preprocessed_text'] = self.preprocessor.preprocess(state.get('raw_text', ''))

        # Analyst
        try:
            state['bert_result'] = self.classifier.classify(state['preprocessed_text'])
            state['rag_assessment'] = self.rag.assess(
                threat_id=state['id'],
                threat_text=state['preprocessed_text'],
                metadata={'category': state['bert_result']['category'], 'risk_tier': 'PENDING'}
            )
            state['risk_result'] = self.scorer.score(
                state['preprocessed_text'],
                state['bert_result'],
                similarity_count=state['rag_assessment'].get('similar_count', 0),
            )
            self.graph.ingest_threat(state)
            state['graph_updated'] = True
        except Exception as e:
            state['error'] = str(e)
            state.setdefault('bert_result', {'category': 'unknown', 'confidence': 0.5, 'all_probs': {}})
            state.setdefault('risk_result', {'risk_tier': 'MEDIUM', 'risk_score': 0.5, 'tier_probs': {}})
            state.setdefault('rag_assessment', {'assessment': 'Unavailable.', 'similar_count': 0})

        # Escalation (conditional)
        if state['risk_result']['risk_tier'] in ('CRITICAL', 'HIGH'):
            state['escalated'] = True
            state['final_report'] = f"ESCALATION: {state['bert_result']['category'].upper()} | {state['risk_result']['risk_tier']}\n{state['rag_assessment'].get('assessment', '')}"

        state['processing_time_ms'] = (time.time() - t0) * 1000
        return state
