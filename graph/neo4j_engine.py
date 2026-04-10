"""
graph/neo4j_engine.py — Neo4j-backed breach attribution graph.
Falls back to in-memory graph (networkx) if Neo4j is unavailable.
"""
import time
from collections import defaultdict
from typing import Optional


class ThreatGraphEngine:
    """
    Manages a graph of threat posts, actors, and breach indicators.
    Automatically links posts that share 3+ breach indicators (coordinated campaign detection).
    """

    def __init__(self, uri: str = "bolt://localhost:7687",
                 user: str = "neo4j", password: str = "event_horizon"):
        self._driver = None
        self._use_neo4j = False
        self._memory_graph = {
            'nodes': {},   # id -> node dict
            'edges': [],   # list of {source, target, type}
        }
        self._stats = defaultdict(int)
        self._try_connect(uri, user, password)

    def _try_connect(self, uri, user, password):
        try:
            from neo4j import GraphDatabase
            self._driver = GraphDatabase.driver(uri, auth=(user, password))
            self._driver.verify_connectivity()
            self._use_neo4j = True
            self._init_schema()
            print("[Graph] Connected to Neo4j")
        except Exception as e:
            print(f"[Graph] Neo4j unavailable ({e}) — using in-memory graph")

    def _init_schema(self):
        with self._driver.session() as session:
            session.run("CREATE CONSTRAINT IF NOT EXISTS FOR (t:ThreatPost) REQUIRE t.id IS UNIQUE")
            session.run("CREATE CONSTRAINT IF NOT EXISTS FOR (a:Actor) REQUIRE a.pseudonym IS UNIQUE")

    def ingest_threat(self, state: dict):
        node = {
            'id': state.get('id', ''),
            'category': state.get('bert_result', {}).get('category', 'unknown'),
            'risk_tier': state.get('risk_result', {}).get('risk_tier', 'MEDIUM'),
            'confidence': state.get('bert_result', {}).get('confidence', 0.5),
            'actor': state.get('actor_pseudonym', 'unknown'),
            'org_type': state.get('org_type', 'unknown'),
            'data_type': state.get('data_type', 'unknown'),
            'timestamp': state.get('timestamp', ''),
            'summary': state.get('preprocessed_text', '')[:150],
            'escalated': state.get('escalated', False),
        }
        if self._use_neo4j:
            self._neo4j_ingest(node)
        else:
            self._memory_ingest(node)
        self._stats['total_ingested'] += 1

    def _neo4j_ingest(self, node: dict):
        with self._driver.session() as session:
            session.execute_write(self._create_nodes_tx, node)
            session.execute_write(self._link_indicators_tx, node)
            session.execute_write(self._run_attribution_tx)

    @staticmethod
    def _create_nodes_tx(tx, node: dict):
        tx.run("""
            MERGE (t:ThreatPost {id: $id})
            SET t.category = $category,
                t.risk_tier = $risk_tier,
                t.confidence = $confidence,
                t.org_type = $org_type,
                t.data_type = $data_type,
                t.timestamp = $timestamp,
                t.summary = $summary,
                t.escalated = $escalated
        """, **node)
        tx.run("""
            MERGE (a:Actor {pseudonym: $actor})
            WITH a
            MATCH (t:ThreatPost {id: $id})
            MERGE (t)-[:POSTED_BY]->(a)
        """, actor=node['actor'], id=node['id'])

    @staticmethod
    def _link_indicators_tx(tx, node: dict):
        tx.run("""
            MATCH (p1:ThreatPost {id: $id}), (p2:ThreatPost)
            WHERE p1 <> p2
              AND p2.data_type = $data_type
              AND p2.org_type = $org_type
            MERGE (p1)-[:SHARES_INDICATOR]->(p2)
        """, id=node['id'], data_type=node['data_type'], org_type=node['org_type'])

    @staticmethod
    def _run_attribution_tx(tx):
        tx.run("""
            MATCH (p1:ThreatPost)-[:SHARES_INDICATOR]->(p2:ThreatPost)
            WHERE p1 <> p2
            WITH p1, p2, count(*) as shared
            WHERE shared >= 2
            MERGE (p1)-[:LINKED_CAMPAIGN]->(p2)
        """)

    def _memory_ingest(self, node: dict):
        nid = node['id']
        self._memory_graph['nodes'][nid] = node

        # Link nodes with same org_type + data_type
        for other_id, other in self._memory_graph['nodes'].items():
            if other_id == nid:
                continue
            if (other.get('org_type') == node.get('org_type') and
                    other.get('data_type') == node.get('data_type')):
                edge = {'source': nid, 'target': other_id, 'type': 'SHARES_INDICATOR'}
                if edge not in self._memory_graph['edges']:
                    self._memory_graph['edges'].append(edge)
                    self._stats['edges_created'] += 1

    def get_graph_snapshot(self, limit: int = 80) -> dict:
        if self._use_neo4j:
            return self._neo4j_snapshot(limit)
        return self._memory_snapshot(limit)

    def _neo4j_snapshot(self, limit: int) -> dict:
        with self._driver.session() as session:
            result = session.run("""
                MATCH (p:ThreatPost)
                OPTIONAL MATCH (p)-[r:SHARES_INDICATOR|LINKED_CAMPAIGN]->(p2:ThreatPost)
                RETURN p, type(r) as rel_type, p2 LIMIT $limit
            """, limit=limit)
            nodes_seen = {}
            edges = []
            for record in result:
                n = record['p']
                nid = n['id']
                if nid not in nodes_seen:
                    nodes_seen[nid] = {
                        'id': nid,
                        'category': n.get('category', 'unknown'),
                        'risk_tier': n.get('risk_tier', 'MEDIUM'),
                        'actor': n.get('actor', ''),
                    }
                if record['p2']:
                    edges.append({
                        'source': nid,
                        'target': record['p2']['id'],
                        'type': record['rel_type'],
                    })
            return {'nodes': list(nodes_seen.values()), 'edges': edges}

    def _memory_snapshot(self, limit: int) -> dict:
        nodes = list(self._memory_graph['nodes'].values())[:limit]
        node_ids = {n['id'] for n in nodes}
        edges = [e for e in self._memory_graph['edges']
                 if e['source'] in node_ids and e['target'] in node_ids]
        return {'nodes': nodes, 'edges': edges}

    def get_stats(self) -> dict:
        total_nodes = len(self._memory_graph['nodes']) if not self._use_neo4j else self._stats['total_ingested']
        return {
            'total_threats': total_nodes,
            'edges_created': self._stats['edges_created'],
            'backend': 'neo4j' if self._use_neo4j else 'in-memory',
        }

    def close(self):
        if self._driver:
            self._driver.close()
