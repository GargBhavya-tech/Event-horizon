// components/LiveFeed.jsx — Real-time scrolling threat cards
import React, { useState } from 'react';
import { RISK_COLORS, RISK_BG, CATEGORY_ICONS, CATEGORY_LABELS, parseAssessment } from '../utils/helpers';

function ThreatModal({ threat, onClose }) {
  if (!threat) return null;
  const assessment = parseAssessment(threat.assessment);

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal-box" onClick={e => e.stopPropagation()}>
        <button className="modal-close" onClick={onClose}>✕</button>
        <div className="modal-header">
          <span className="modal-icon">{CATEGORY_ICONS[threat.category] || '❓'}</span>
          <div>
            <div className="modal-title">{CATEGORY_LABELS[threat.category] || threat.category.toUpperCase()}</div>
            <div className="modal-sub">ID: {threat.id} · Actor: {threat.actor}</div>
          </div>
          <span className="risk-badge" style={{
            color: RISK_COLORS[threat.risk_tier],
            border: `1px solid ${RISK_COLORS[threat.risk_tier]}`,
          }}>{threat.risk_tier}</span>
        </div>

        <div className="modal-section">
          <div className="modal-section-title">RAW INTELLIGENCE</div>
          <div className="modal-raw">{threat.summary}</div>
        </div>

        {threat.assessment && (
          <div className="modal-section">
            <div className="modal-section-title">AI ASSESSMENT · {threat.similar_count} similar retrieved</div>
            <div className="assessment-grid">
              {assessment.actor_profile && (
                <div className="assess-row"><span className="assess-label">ACTOR PROFILE</span><span>{assessment.actor_profile}</span></div>
              )}
              {assessment.impact_radius && (
                <div className="assess-row"><span className="assess-label">IMPACT RADIUS</span><span>{assessment.impact_radius}</span></div>
              )}
              {assessment.confidence && (
                <div className="assess-row"><span className="assess-label">CONFIDENCE</span>
                  <span style={{ color: assessment.confidence === 'HIGH' ? '#44ff88' : assessment.confidence === 'LOW' ? '#ffd700' : '#ff6600' }}>
                    {assessment.confidence}
                  </span>
                </div>
              )}
              {assessment.recommended_action && (
                <div className="assess-row"><span className="assess-label">ACTION</span><span>{assessment.recommended_action}</span></div>
              )}
              {assessment.novelty_score && (
                <div className="assess-row"><span className="assess-label">NOVELTY</span>
                  <span>{assessment.novelty_score}/10</span>
                </div>
              )}
            </div>
          </div>
        )}

        {threat.report && (
          <div className="modal-section">
            <div className="modal-section-title">ESCALATION REPORT</div>
            <pre className="modal-report">{threat.report}</pre>
          </div>
        )}

        <div className="modal-footer">
          <span>BERT: {(threat.confidence * 100).toFixed(1)}%</span>
          <span>Risk Score: {(threat.risk_score * 100).toFixed(1)}%</span>
          <span>Processed in {threat.processing_ms}ms</span>
          <span>Org: {threat.org_type}</span>
        </div>
      </div>
    </div>
  );
}

function ThreatCard({ threat, onClick, isNew }) {
  const color = RISK_COLORS[threat.risk_tier] || '#888';
  const bg = RISK_BG[threat.risk_tier] || 'rgba(255,255,255,0.03)';

  return (
    <div
      className={`threat-card ${isNew ? 'threat-card-new' : ''}`}
      style={{ borderLeft: `3px solid ${color}`, background: bg }}
      onClick={() => onClick(threat)}
    >
      <div className="threat-card-top">
        <span className="threat-icon">{CATEGORY_ICONS[threat.category] || '❓'}</span>
        <span className="threat-cat" style={{ color }}>{CATEGORY_LABELS[threat.category] || threat.category.toUpperCase()}</span>
        <span className="threat-badge" style={{ color, borderColor: color }}>{threat.risk_tier}</span>
        {threat.escalated && <span className="escalated-tag">⚡ ESCALATED</span>}
      </div>
      <div className="threat-summary">{threat.summary?.slice(0, 120)}...</div>
      <div className="threat-meta">
        <span>🎭 {threat.actor}</span>
        <span>🏢 {threat.org_type}</span>
        <span>🎯 {threat.similar_count} similar</span>
        <span className="threat-conf">BERT {(threat.confidence * 100).toFixed(0)}%</span>
      </div>
    </div>
  );
}

export default function LiveFeed({ threats, latestThreat }) {
  const [selected, setSelected] = useState(null);
  const [filter, setFilter] = useState('ALL');

  const FILTERS = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

  const filtered = filter === 'ALL'
    ? threats
    : threats.filter(t => t.risk_tier === filter);

  return (
    <div className="panel feed-panel">
      <div className="panel-header">
        <span className="panel-title">⚡ LIVE FEED</span>
        <span className="feed-count">{threats.length} intercepted</span>
      </div>

      <div className="filter-bar">
        {FILTERS.map(f => (
          <button
            key={f}
            className={`filter-btn ${filter === f ? 'filter-active' : ''}`}
            style={filter === f ? { borderColor: RISK_COLORS[f] || '#ffd700', color: RISK_COLORS[f] || '#ffd700' } : {}}
            onClick={() => setFilter(f)}
          >{f}</button>
        ))}
      </div>

      <div className="feed-scroll">
        {filtered.length === 0 && (
          <div className="feed-empty">
            <div className="feed-empty-icon">👁</div>
            <div>Surveillance active. Waiting for signals...</div>
          </div>
        )}
        {filtered.map((t, i) => (
          <ThreatCard
            key={t.id}
            threat={t}
            onClick={setSelected}
            isNew={i === 0 && t.id === latestThreat?.id}
          />
        ))}
      </div>

      {selected && <ThreatModal threat={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}
