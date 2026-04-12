// hooks/useWebSocket.js — WebSocket connection + state management
import { useState, useEffect, useRef, useCallback } from 'react';

const WS_URL = process.env.REACT_APP_WS_URL || 'ws://localhost:8000/ws/live';
const API_URL = process.env.REACT_APP_API_URL || 'http://localhost:8000';

export function useWebSocket() {
  const [threats, setThreats] = useState([]);
  const [graphData, setGraphData] = useState({ nodes: [], edges: [] });
  const [metrics, setMetrics] = useState({
    total_processed: 0,
    critical_count: 0,
    high_count: 0,
    throughput_per_min: 0,
    graph_stats: { total_threats: 0, edges_created: 0 },
    rag_metrics: { collection_size: 0, avg_latency_ms: 0 },
  });
  const [connected, setConnected] = useState(false);
  const [feedRunning, setFeedRunning] = useState(false);
  const [latestThreat, setLatestThreat] = useState(null);
  const wsRef = useRef(null);
  const reconnectTimer = useRef(null);

  const connect = useCallback(() => {
    if (wsRef.current?.readyState === WebSocket.OPEN) return;

    const ws = new WebSocket(WS_URL);
    wsRef.current = ws;

    ws.onopen = () => {
      setConnected(true);
      console.log('[WS] Connected');
    };

    ws.onmessage = (e) => {
      try {
        const msg = JSON.parse(e.data);
        if (msg.type === 'new_threat') {
          setLatestThreat(msg.threat);
          setThreats(prev => {
            const updated = [msg.threat, ...prev];
            return updated.slice(0, 200);
          });
          if (msg.graph) setGraphData(msg.graph);
          if (msg.metrics) setMetrics(msg.metrics);
        } else if (msg.type === 'history') {
          setThreats(msg.threats || []);
          if (msg.graph) setGraphData(msg.graph);
        } else if (msg.type === 'stream_token') {
          console.log(`[LLM STREAM: ${msg.id}] ${msg.chunk}`);
          setThreats(prev => prev.map(t => {
            if (t.id === msg.id) {
              return { ...t, streamed_report: (t.streamed_report || '') + msg.chunk };
            }
            return t;
          }));
        } else if (msg.type === 'reset') {
          setThreats([]);
          setGraphData({ nodes: [], edges: [] });
          setFeedRunning(false);
        } else if (msg.type === 'feed_complete') {
          setFeedRunning(false);
        }
      } catch (err) {
        console.error('[WS] Parse error', err);
      }
    };

    ws.onclose = () => {
      setConnected(false);
      reconnectTimer.current = setTimeout(connect, 3000);
    };

    ws.onerror = () => ws.close();
  }, []);

  useEffect(() => {
    connect();
    return () => {
      clearTimeout(reconnectTimer.current);
      wsRef.current?.close();
    };
  }, [connect]);

  const startFeed = async () => {
    await fetch(`${API_URL}/simulate/start`, { method: 'POST' });
    setFeedRunning(true);
  };

  const pauseFeed = async () => {
    await fetch(`${API_URL}/simulate/pause`, { method: 'POST' });
    setFeedRunning(false);
  };

  const resetFeed = async () => {
    await fetch(`${API_URL}/simulate/reset`, { method: 'POST' });
    setFeedRunning(false);
  };

  const ingestManual = async (text) => {
    const res = await fetch(`${API_URL}/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text }),
    });
    return res.json();
  };

  return {
    threats, graphData, metrics, connected,
    feedRunning, latestThreat,
    startFeed, pauseFeed, resetFeed, ingestManual,
  };
}
