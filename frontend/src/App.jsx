// App.jsx — Main layout: Casino Floor dashboard
import React from 'react';
import { useWebSocket } from './hooks/useWebSocket';
import LiveFeed from './components/LiveFeed';
import NetworkGraph from './components/NetworkGraph';
import Dashboard from './components/Dashboard';
import EscalationLog from './components/EscalationLog';
import ControlPanel from './components/ControlPanel';
import './App.css';

export default function App() {
  const {
    threats, graphData, metrics, connected,
    feedRunning, latestThreat,
    startFeed, pauseFeed, resetFeed, ingestManual,
  } = useWebSocket();

  return (
    <div className="app">
      {/* Header */}
      <header className="app-header">
        <div className="header-left">
          <div className="logo">
            <span className="logo-icon">🌑</span>
            <span className="logo-text">EVENT<span className="logo-accent">HORIZON</span></span>
          </div>
          <div className="logo-sub">DARK WEB THREAT INTELLIGENCE PLATFORM</div>
        </div>
        <div className="header-center">
          <div className="ticker">
            {threats.slice(0, 5).map(t => (
              <span key={t.id} className={`tick-item tick-${t.risk_tier}`}>
                ● {t.category?.toUpperCase().replace('_', '-')} [{t.risk_tier}]
              </span>
            ))}
          </div>
        </div>
        <div className="header-right">
          <div className="header-tagline">"The house always watches."</div>
        </div>
      </header>

      {/* Control panel */}
      <ControlPanel
        connected={connected}
        feedRunning={feedRunning}
        onStart={startFeed}
        onPause={pauseFeed}
        onReset={resetFeed}
        onIngest={ingestManual}
      />

      {/* Main grid */}
      <div className="main-grid">
        {/* Left — Live feed */}
        <div className="col-left">
          <LiveFeed threats={threats} latestThreat={latestThreat} />
        </div>

        {/* Center — Graph + Dashboard */}
        <div className="col-center">
          <NetworkGraph graphData={graphData} />
          <Dashboard threats={threats} metrics={metrics} />
        </div>

        {/* Right — Escalation log */}
        <div className="col-right">
          <EscalationLog threats={threats} />
        </div>
      </div>

      <footer className="app-footer">
        <span>HackNite 2026 · AI/ML Track · Sin City</span>
        <span>BERT + XGBoost + RAG + LangGraph + Neo4j</span>
        <span>© Event Horizon</span>
      </footer>
    </div>
  );
}
