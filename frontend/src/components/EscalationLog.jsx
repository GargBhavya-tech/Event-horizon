// components/EscalationLog.jsx — CRITICAL/HIGH threat reports
import React, { useState, useEffect } from 'react';
import { RISK_COLORS, CATEGORY_ICONS, CATEGORY_LABELS } from '../utils/helpers';

export default function EscalationLog({ threats }) {
  const [expanded, setExpanded] = useState(null);
  const [lastSeen, setLastSeen] = useState(null);

  const escalated = threats.filter(t => t.escalated || t.risk_tier === 'CRITICAL' || t.risk_tier === 'HIGH');

  // Auto-expand the newest escalation
  useEffect(() => {
    if (escalated.length > 0 && escalated[0].id !== lastSeen) {
      setExpanded(escalated[0].id);
      setLastSeen(escalated[0].id);
    }
  }, [escalated, lastSeen]);

  return (
    <div className="panel escalation-panel">
      <div className="panel-header">
        <span className="panel-title">⚡ ESCALATION LOG</span>
        <span className="escalation-count" style={{ color: '#ff2222' }}>
          {escalated.length} active
        </span>
      </div>

      <div className="escalation-scroll">
        {escalated.length === 0 && (
          <div className="feed-empty">
            <div style={{ fontSize: 28 }}>🛡</div>
            <div>No escalations yet</div>
          </div>
        )}
        {escalated.map(t => (
          <div
            key={t.id}
            className={`escalation-item ${expanded === t.id ? 'escalation-expanded' : ''}`}
            style={{ borderColor: RISK_COLORS[t.risk_tier] }}
            onClick={() => setExpanded(expanded === t.id ? null : t.id)}
          >
            <div className="escalation-header">
              <span>{CATEGORY_ICONS[t.category]}</span>
              <span style={{ color: RISK_COLORS[t.risk_tier], fontWeight: 700 }}>
                {CATEGORY_LABELS[t.category] || t.category.toUpperCase()}
              </span>
              <span className="esc-tier" style={{ color: RISK_COLORS[t.risk_tier] }}>
                {t.risk_tier}
              </span>
              <span style={{ marginLeft: 'auto', fontSize: 10, opacity: 0.5 }}>
                {t.actor}
              </span>
              <span style={{ opacity: 0.4, fontSize: 11 }}>{expanded === t.id ? '▲' : '▼'}</span>
            </div>

            <div className="escalation-preview">{t.summary?.slice(0, 90)}...</div>

            {expanded === t.id && (
              <div className="escalation-body">
                {t.streamed_report ? (
                  <pre className="esc-report">
                    {t.streamed_report}
                    <span className="cursor-blink">|</span>
                  </pre>
                ) : t.report ? (
                  <pre className="esc-report">{t.report}</pre>
                ) : t.assessment ? (
                  <div className="esc-assessment">{t.assessment}</div>
                ) : null}
                <div className="esc-footer">
                  <span>Confidence: {(t.confidence * 100).toFixed(1)}%</span>
                  <span>Similar: {t.similar_count}</span>
                  <span>Org: {t.org_type}</span>
                  <span>Data: {t.data_type}</span>
                </div>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
