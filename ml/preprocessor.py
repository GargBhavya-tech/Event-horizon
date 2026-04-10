"""
ml/preprocessor.py — Normalizes raw dark web post text.
Handles l33t speak, PGP headers, base64 blobs, unicode abuse.
"""
import re
import unicodedata
import string


LEET_MAP = {
    '0': 'o', '1': 'i', '3': 'e', '4': 'a',
    '5': 's', '7': 't', '@': 'a', '$': 's',
    '!': 'i', '+': 't',
}

THREAT_KEYWORDS = [
    'exploit', 'breach', 'dump', 'leak', 'hack', 'malware', 'ransomware',
    'credentials', 'credentials', 'zero-day', 'zeroday', 'backdoor', 'rootkit',
    'botnet', 'ddos', 'phishing', 'fullz', 'logs', 'accesses', 'remote',
    'shell', 'inject', 'payload', 'exfil', 'encrypt', 'decrypt', 'ransom',
    'database', 'records', 'accounts', 'passwords', 'tokens', 'keys',
    'bitcoin', 'monero', 'xmr', 'btc', 'escrow', 'auction', 'bulk',
    'admin', 'domain', 'privilege', 'escalation', 'bypass', 'obfuscate',
]


class DarkWebPreprocessor:
    """Preprocesses raw dark web forum posts for ML classification."""

    def preprocess(self, text: str) -> str:
        """Full preprocessing pipeline."""
        text = self._strip_pgp_blocks(text)
        text = self._strip_base64_blobs(text)
        text = self._normalize_unicode(text)
        text = self._reverse_leet(text)
        text = self._normalize_whitespace(text)
        return text

    def _strip_pgp_blocks(self, text: str) -> str:
        return re.sub(
            r'-----BEGIN PGP.*?-----END PGP[^-]*-----',
            '[PGP_BLOCK]',
            text,
            flags=re.DOTALL | re.IGNORECASE
        )

    def _strip_base64_blobs(self, text: str) -> str:
        # Remove long base64 strings (40+ chars)
        return re.sub(r'[A-Za-z0-9+/]{40,}={0,2}', '[ENCODED_DATA]', text)

    def _normalize_unicode(self, text: str) -> str:
        # Normalize unicode, convert lookalike chars
        text = unicodedata.normalize('NFKD', text)
        # Keep only printable ASCII + common punctuation
        return ''.join(c if ord(c) < 128 else ' ' for c in text)

    def _reverse_leet(self, text: str) -> str:
        """Reverse l33t speak substitutions selectively (within words, not standalone)."""
        result = []
        for word in text.split():
            # Only reverse leet inside words longer than 2 chars
            if len(word) > 2:
                new_word = ''.join(LEET_MAP.get(c, c) for c in word)
                result.append(new_word)
            else:
                result.append(word)
        return ' '.join(result)

    def _normalize_whitespace(self, text: str) -> str:
        text = re.sub(r'\s+', ' ', text)
        return text.strip().lower()

    def extract_features_text(self, text: str) -> dict:
        """Extract simple text-level features used downstream by XGBoost."""
        preprocessed = self.preprocess(text)
        words = preprocessed.split()
        keyword_hits = sum(1 for w in words if w in THREAT_KEYWORDS)
        has_price = bool(re.search(r'\$[\d,]+|\d+\s*(btc|xmr|monero)', preprocessed))
        has_urgency = bool(re.search(r'48hrs|72hrs|limited|auction|deadline|24hr|hours only', preprocessed))
        volume_match = re.search(r'(\d+)[mk]?\s*(records|accounts|logins|users|profiles|gb|tb)', preprocessed)
        volume_score = 0.0
        if volume_match:
            raw = volume_match.group(1)
            volume_score = min(float(raw) / 1_000_000, 1.0)

        return {
            'keyword_density': keyword_hits / max(len(words), 1),
            'has_price': int(has_price),
            'has_urgency': int(has_urgency),
            'volume_score': volume_score,
            'word_count': len(words),
            'char_count': len(preprocessed),
        }


if __name__ == '__main__':
    p = DarkWebPreprocessor()
    sample = "S3ll1ng fresh bank acc0unts -----BEGIN PGP SIGNATURE----- abc123xyz -----END PGP SIGNATURE----- BTC only"
    print(p.preprocess(sample))
    print(p.extract_features_text(sample))
