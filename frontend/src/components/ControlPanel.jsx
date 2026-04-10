// components/ControlPanel.jsx — Start / pause / reset + manual ingest
import React, { useState } from 'react';

export default function ControlPanel({ connected, feedRunning, onStart, onPause, onReset, onIngest }) {
  const [manualText, setManualText] = useState('');
  const [ingesting, setIngesting] = useState(false);
  const [ingestResult, setIngestResult] = useState(null);

  const handleIngest = async () => {
    if (!manualText.trim()) return;
    setIngesting(true);
    setIngestResult(null);
    try {
      const result = await onIngest(manualText);
      setIngestResult(result);
      setManualText('');
    } catch (e) {
      setIngestResult({ error: e.message });
    } finally {
      setIngesting(false);
    }
  };

  return (
    <div className="control-panel">
      <div className="control-left">
        <div className={`conn-indicator ${connected ? 'conn-on' : 'conn-off'}`}>
          <span className="conn-dot" />
          {connected ? 'CONNECTED' : 'RECONNECTING...'}
        </div>

        <button
          className={`ctrl-btn ${feedRunning ? 'ctrl-btn-pause' : 'ctrl-btn-start'}`}
          onClick={feedRunning ? onPause : onStart}
        >
          {feedRunning ? '⏸ PAUSE' : '▶ START SIMULATION'}
        </button>

        <button className="ctrl-btn ctrl-btn-reset" onClick={onReset}>
          ↺ RESET
        </button>
      </div>

      <div className="control-right">
        <textarea
          className="manual-input"
          rows={2}
          placeholder="Paste a threat post here for manual analysis..."
          value={manualText}
          onChange={e => setManualText(e.target.value)}
        />
        <button
          className="ctrl-btn ctrl-btn-ingest"
          onClick={handleIngest}
          disabled={ingesting || !manualText.trim()}
        >
          {ingesting ? '⏳ ANALYZING...' : '🔍 ANALYZE'}
        </button>
        {ingestResult && !ingestResult.error && (
          <div className="ingest-result">
            <span style={{ color: '#44ff88' }}>✓</span>
            <span>{ingestResult.category?.toUpperCase()} · {ingestResult.risk_tier}</span>
            <span style={{ opacity: 0.6 }}>{(ingestResult.confidence * 100).toFixed(0)}% conf</span>
          </div>
        )}
      </div>
    </div>
  );
}
