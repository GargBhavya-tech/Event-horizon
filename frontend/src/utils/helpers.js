// utils/helpers.js

export const RISK_COLORS = {
  CRITICAL: '#ff2222',
  HIGH: '#ff6600',
  MEDIUM: '#ffd700',
  LOW: '#44ff88',
};

export const RISK_BG = {
  CRITICAL: 'rgba(255,34,34,0.12)',
  HIGH: 'rgba(255,102,0,0.12)',
  MEDIUM: 'rgba(255,215,0,0.10)',
  LOW: 'rgba(68,255,136,0.08)',
};

export const CATEGORY_ICONS = {
  credentials: '🔑',
  ransomware: '🔒',
  zero_day: '💀',
  fraud: '💳',
  pii: '🪪',
  ddos: '🌊',
  insider: '🕵️',
  benign: '📋',
  unknown: '❓',
};

export const CATEGORY_LABELS = {
  credentials: 'CREDENTIALS',
  ransomware: 'RANSOMWARE',
  zero_day: 'ZERO-DAY',
  fraud: 'FRAUD KIT',
  pii: 'PII DUMP',
  ddos: 'DDoS-FOR-HIRE',
  insider: 'INSIDER THREAT',
  benign: 'BENIGN',
  unknown: 'UNKNOWN',
};

export function timeAgo(isoString) {
  if (!isoString) return '';
  const now = Date.now();
  const then = new Date(isoString).getTime();
  const diff = Math.floor((now - then) / 1000);
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

export function parseAssessment(text) {
  if (!text) return {};
  const result = {};
  const lines = text.split('\n');
  for (const line of lines) {
    const sep = line.indexOf(':');
    if (sep === -1) continue;
    const key = line.slice(0, sep).trim().toLowerCase().replace(/\s+/g, '_');
    const val = line.slice(sep + 1).trim();
    if (key && val) result[key] = val;
  }
  return result;
}

export function formatNumber(n) {
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return String(Math.floor(n));
}
