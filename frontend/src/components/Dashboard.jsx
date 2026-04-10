// components/Dashboard.jsx — Live metrics and chart panels
import React, { useMemo } from 'react';
import {
  PieChart, Pie, Cell, Tooltip, ResponsiveContainer,
  BarChart, Bar, XAxis, YAxis, CartesianGrid,
  AreaChart, Area,
} from 'recharts';
import { RISK_COLORS, CATEGORY_LABELS, formatNumber } from '../utils/helpers';

const CATEGORY_COLORS = {
  credentials: '#3b82f6',
  ransomware: '#ff2222',
  zero_day: '#ff00ff',
  fraud: '#ffd700',
  pii: '#ff6600',
  ddos: '#00bfff',
  insider: '#ff4488',
  benign: '#44ff88',
};

function StatCard({ label, value, sub, color }) {
  return (
    <div className="stat-card" style={{ borderColor: color || '#ffd70033' }}>
      <div className="stat-value" style={{ color: color || '#ffd700' }}>{value}</div>
      <div className="stat-label">{label}</div>
      {sub && <div className="stat-sub">{sub}</div>}
    </div>
  );
}

export default function Dashboard({ threats, metrics }) {
  const riskDist = useMemo(() => {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    threats.forEach(t => { if (counts[t.risk_tier] !== undefined) counts[t.risk_tier]++; });
    return Object.entries(counts)
      .filter(([, v]) => v > 0)
      .map(([name, value]) => ({ name, value }));
  }, [threats]);

  const catDist = useMemo(() => {
    const counts = {};
    threats.forEach(t => { counts[t.category] = (counts[t.category] || 0) + 1; });
    return Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 7)
      .map(([name, value]) => ({ name: name.replace('_', '-'), value, full: name }));
  }, [threats]);

  const confidenceHist = useMemo(() => {
    const buckets = Array.from({ length: 10 }, (_, i) => ({
      range: `${i * 10}-${(i + 1) * 10}%`,
      count: 0,
    }));
    threats.forEach(t => {
      const idx = Math.min(Math.floor(t.confidence * 10), 9);
      buckets[idx].count++;
    });
    return buckets.filter(b => b.count > 0);
  }, [threats]);

  const escalated = threats.filter(t => t.escalated).length;
  const avgConf = threats.length
    ? (threats.reduce((s, t) => s + t.confidence, 0) / threats.length * 100).toFixed(1)
    : '—';

  return (
    <div className="panel dashboard-panel">
      <div className="panel-header">
        <span className="panel-title">📊 INTELLIGENCE DASHBOARD</span>
        <span style={{ fontSize: 11, opacity: 0.5 }}>live metrics</span>
      </div>

      <div className="stats-row">
        <StatCard
          label="TOTAL PROCESSED"
          value={formatNumber(metrics.total_processed)}
          color="#ffd700"
        />
        <StatCard
          label="CRITICAL"
          value={metrics.critical_count}
          color={RISK_COLORS.CRITICAL}
          sub="threats"
        />
        <StatCard
          label="HIGH"
          value={metrics.high_count}
          color={RISK_COLORS.HIGH}
          sub="threats"
        />
        <StatCard
          label="ESCALATED"
          value={escalated}
          color="#ff44aa"
          sub="reports"
        />
        <StatCard
          label="THROUGHPUT"
          value={metrics.throughput_per_min.toFixed(1)}
          color="#44ff88"
          sub="/ min"
        />
        <StatCard
          label="AVG CONFIDENCE"
          value={`${avgConf}%`}
          color="#00bfff"
        />
      </div>

      <div className="charts-row">
        {/* Risk distribution donut */}
        <div className="chart-box">
          <div className="chart-title">RISK DISTRIBUTION</div>
          {riskDist.length > 0 ? (
            <ResponsiveContainer width="100%" height={160}>
              <PieChart>
                <Pie
                  data={riskDist}
                  cx="50%"
                  cy="50%"
                  innerRadius={45}
                  outerRadius={70}
                  paddingAngle={3}
                  dataKey="value"
                >
                  {riskDist.map((entry) => (
                    <Cell key={entry.name} fill={RISK_COLORS[entry.name]} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ background: '#0d0d0d', border: '1px solid #333', color: '#ffd700', fontSize: 11 }}
                  formatter={(v, n) => [v, n]}
                />
              </PieChart>
            </ResponsiveContainer>
          ) : <div className="chart-empty">Awaiting data...</div>}
        </div>

        {/* Category bar chart */}
        <div className="chart-box chart-box-wide">
          <div className="chart-title">THREAT CATEGORIES</div>
          {catDist.length > 0 ? (
            <ResponsiveContainer width="100%" height={160}>
              <BarChart data={catDist} margin={{ top: 5, right: 10, left: -20, bottom: 5 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" />
                <XAxis dataKey="name" tick={{ fontSize: 9, fill: '#888', fontFamily: 'monospace' }} />
                <YAxis tick={{ fontSize: 9, fill: '#888' }} />
                <Tooltip
                  contentStyle={{ background: '#0d0d0d', border: '1px solid #333', color: '#ffd700', fontSize: 11 }}
                />
                <Bar dataKey="value" radius={[2, 2, 0, 0]}>
                  {catDist.map((entry) => (
                    <Cell key={entry.name} fill={CATEGORY_COLORS[entry.full] || '#888'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          ) : <div className="chart-empty">Awaiting data...</div>}
        </div>

        {/* Confidence histogram */}
        <div className="chart-box">
          <div className="chart-title">BERT CONFIDENCE</div>
          {confidenceHist.length > 0 ? (
            <ResponsiveContainer width="100%" height={160}>
              <BarChart data={confidenceHist} margin={{ top: 5, right: 10, left: -20, bottom: 5 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" />
                <XAxis dataKey="range" tick={{ fontSize: 8, fill: '#888', fontFamily: 'monospace' }} />
                <YAxis tick={{ fontSize: 9, fill: '#888' }} />
                <Tooltip
                  contentStyle={{ background: '#0d0d0d', border: '1px solid #333', color: '#ffd700', fontSize: 11 }}
                />
                <Bar dataKey="count" fill="#00bfff" radius={[2, 2, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : <div className="chart-empty">Awaiting data...</div>}
        </div>
      </div>

      <div className="rag-stats">
        <span>🔍 RAG Store: {metrics.rag_metrics?.collection_size || 0} docs</span>
        <span>⚡ Avg LLM: {metrics.rag_metrics?.avg_latency_ms || 0}ms</span>
        <span>🕸 Graph: {metrics.graph_stats?.total_threats || 0} nodes · {metrics.graph_stats?.edges_created || 0} links</span>
        <span>🔗 Backend: {metrics.graph_stats?.backend || 'in-memory'}</span>
      </div>
    </div>
  );
}
