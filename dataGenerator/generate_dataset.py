"""
Event Horizon — Synthetic Dark Web Dataset Generator
Produces 500 high-quality labeled samples.

Models:
  Generation : Gemma 4 31B  via Google AI Studio (free, 1500 RPM)
  Judge      : Llama 3.3 70B via Groq            (free, 1000 RPM)

Env vars required:
  GOOGLE_API_KEY   — https://aistudio.google.com/apikey
  GROQ_API_KEY     — https://console.groq.com/keys

Output: data/synthetic_feed.json, data/train_split.json, data/val_split.json
"""

import os
from dotenv import load_dotenv
load_dotenv()

import json
import random
import re
import time
import hashlib
from pathlib import Path
from datetime import datetime, timedelta

import google.generativeai as genai
from groq import Groq

# ── clients ──────────────────────────────────
genai.configure(api_key=os.getenv("GOOGLE_API_KEY"))
GEN_MODEL   = genai.GenerativeModel("gemini-3.1-flash-lite-preview")   # Gemma 4 31B maps to this endpoint
# JUDGE_CLIENT = Groq(api_key=os.getenv("GROQ_API_KEY"))
# JUDGE_MODEL  = "llama-3.3-70b-versatile"

Path("data").mkdir(exist_ok=True)

# ── thin wrappers so the rest of the code stays clean ──

def call_gen(system: str, user: str, max_tokens: int = 900) -> str:
    """Call Gemma 4 via Google AI Studio."""
    combined = f"{system}\n\n{user}" if system else user
    resp = GEN_MODEL.generate_content(
        combined,
    )
    return resp.text.strip()

# def call_judge(user: str) -> str:
#     """Call Llama 3.3 70B via Groq for evaluation."""
#     resp = JUDGE_CLIENT.chat.completions.create(
#         model=JUDGE_MODEL,
#         messages=[{"role": "user", "content": user}]
#     )
#     return resp.choices[0].message.content.strip()

# ─────────────────────────────────────────────
# CATEGORY CONFIGURATION
# ─────────────────────────────────────────────

CATEGORIES = {
    "credentials": {
        "count": 80,
        "risk_distribution": {"CRITICAL": 0.30, "HIGH": 0.45, "MEDIUM": 0.20, "LOW": 0.05},
        "description": "Stolen credential dumps: bank logins, email:password combos, SSNs, corporate VPN credentials",
        "indicators": ["credential_type", "record_count", "source_org", "data_freshness"],
        "realism_hints": [
            "Include record counts like '2.3M accounts' or '47k verified logins'",
            "Mention data freshness: '0-day breach', 'fresh combo list', 'verified working 2024'",
            "Reference specific sectors: banking, healthcare, government, e-commerce",
            "Include sample data teasers: partial email domains, bank names",
            "Pricing in BTC or XMR, sometimes per-record pricing",
        ]
    },
    "ransomware": {
        "count": 70,
        "risk_distribution": {"CRITICAL": 0.50, "HIGH": 0.35, "MEDIUM": 0.12, "LOW": 0.03},
        "description": "Ransomware-as-a-Service listings, victim announcements, affiliate recruitment, payment demands",
        "indicators": ["ransomware_variant", "victim_org", "ransom_amount", "deadline"],
        "realism_hints": [
            "RaaS listings: mention affiliate revenue splits like '70/30', 'decryptor escrow'",
            "Victim announcements: partial org name, sector, data exfil proof teaser",
            "Specific ransomware names or imply custom builds",
            "Payment deadlines with countdown urgency",
            "Technical details: encryption algo, persistence methods (vague)",
        ]
    },
    "zero_day": {
        "count": 60,
        "risk_distribution": {"CRITICAL": 0.55, "HIGH": 0.35, "MEDIUM": 0.08, "LOW": 0.02},
        "description": "Zero-day exploit sales, PoC offerings, vulnerability details for unpatched systems",
        "indicators": ["cve_reference", "target_software", "impact_type", "proof_of_concept"],
        "realism_hints": [
            "Reference CVE-style IDs (can be fictional but plausible: CVE-2024-XXXXX)",
            "Target specific software versions: 'pre-patch Windows 11 build', 'Apache 2.4.x'",
            "Technical impact: RCE, LPE, auth bypass, memory corruption",
            "Proof-of-concept availability: 'PoC available on escrow', 'video demo on request'",
            "Pricing tiers: exclusive vs non-exclusive, price range $5k-$500k",
        ]
    },
    "fraud": {
        "count": 80,
        "risk_distribution": {"CRITICAL": 0.20, "HIGH": 0.40, "MEDIUM": 0.30, "LOW": 0.10},
        "description": "Carding tools, fake ID templates, phishing kits, money mule recruitment, bank fraud kits",
        "indicators": ["fraud_type", "target_bank_or_brand", "kit_version", "success_rate"],
        "realism_hints": [
            "Phishing kits: target brand, update frequency, anti-detection features",
            "Carding: BIN ranges, country availability, CVV freshness",
            "Fake IDs: supported countries, turnaround time, template quality",
            "Money mule ads: phrased as 'financial agent' or 'payment processor' jobs",
            "Include seller rep scores or escrow references",
        ]
    },
    "pii": {
        "count": 80,
        "risk_distribution": {"CRITICAL": 0.35, "HIGH": 0.40, "MEDIUM": 0.20, "LOW": 0.05},
        "description": "Bulk PII sales: medical records, voter data, employee lists, SSN databases, insurance records",
        "indicators": ["pii_type", "record_count", "data_fields", "source_sector"],
        "realism_hints": [
            "Specific data fields: 'SSN+DOB+address+phone', 'full medical history incl. prescriptions'",
            "Source sector: healthcare, insurance, government, HR databases",
            "Freshness and verification: 'scraped Q3 2024', 'verified against USPS'",
            "Regional specificity: state, country, sometimes city-level",
            "Bulk pricing tiers and sample availability",
        ]
    },
    "ddos": {
        "count": 50,
        "risk_distribution": {"CRITICAL": 0.15, "HIGH": 0.45, "MEDIUM": 0.30, "LOW": 0.10},
        "description": "DDoS-for-hire services, booter/stresser listings, botnet capacity ads, past target claims",
        "indicators": ["attack_vector", "peak_gbps", "duration", "past_targets"],
        "realism_hints": [
            "Technical specs: peak Gbps, PPS, attack vectors (HTTP flood, UDP amplification, etc.)",
            "Pricing tiers: per-hour, per-day, monthly subscription",
            "Target restrictions (or lack thereof): 'no gaming targets', 'all targets accepted'",
            "Past targets as social proof (obfuscated org names)",
            "Bypass claims: 'bypasses Cloudflare', 'layer 7 capable'",
        ]
    },
    "insider": {
        "count": 40,
        "risk_distribution": {"CRITICAL": 0.45, "HIGH": 0.40, "MEDIUM": 0.12, "LOW": 0.03},
        "description": "Insiders offering corporate access, employee selling data, corporate mole recruitment ads",
        "indicators": ["access_type", "target_org_sector", "data_available", "access_level"],
        "realism_hints": [
            "Access types: VPN credentials, admin panel, database access, physical access",
            "Obfuscate org: 'major US fin*nc**l institution', 'Fortune 500 healthcare co.'",
            "Access level: read-only, full admin, specific system access",
            "Verification offers: 'will provide sample query results as proof'",
            "Extremely cautious tone, code words, operational security mentions",
        ]
    },
    "benign": {
        "count": 40,
        "risk_distribution": {"CRITICAL": 0.00, "HIGH": 0.05, "MEDIUM": 0.20, "LOW": 0.75},
        "description": "Forum chatter, off-topic posts, privacy tools discussion, opsec tips, general dark web community posts",
        "indicators": [],
        "realism_hints": [
            "General forum discussion: Tor configuration, privacy tools, general tech",
            "Off-topic: movies, news commentary, general venting",
            "Legitimate privacy discussion: Tails OS, PGP best practices",
            "Meta-forum posts: rules, introductions, complaints about scammers",
            "Deliberately mundane — no threat content",
        ]
    }
}

ACTOR_ARCHETYPES = [
    {"name": "veteran_broker", "style": "terse, professional, minimal punctuation, established rep",
     "specialty": ["credentials", "pii"], "leet_density": "low"},
    {"name": "reckless_novice", "style": "overpromising, typos, lots of exclamation marks, tries to sound technical",
     "specialty": ["fraud", "ddos"], "leet_density": "high"},
    {"name": "technical_operator", "style": "precise, uses correct technical terminology, cold and factual",
     "specialty": ["zero_day", "ransomware"], "leet_density": "none"},
    {"name": "paranoid_insider", "style": "cryptic, over-uses code words, extremely cautious, short messages",
     "specialty": ["insider"], "leet_density": "low"},
    {"name": "service_vendor", "style": "marketing-like, structured, emphasizes reliability and support",
     "specialty": ["ransomware", "ddos", "fraud"], "leet_density": "low"},
]

# ─────────────────────────────────────────────
# ACTOR CHARACTER SHEET GENERATION
# ─────────────────────────────────────────────

def generate_actor_pool(n=20):
    """Generate a pool of consistent actor pseudonyms with character sheets."""
    print("Generating actor character sheets...")
    
    prompt = f"""Generate {n} realistic dark web forum actor pseudonyms with character sheets.
Each actor should feel like a distinct real person who has been operating on dark web forums.

CRITICAL INSTRUCTION: You MUST output ONLY a valid JSON array.
1. DO NOT wrap the JSON in markdown blocks like ```json or ```.
2. DO NOT output any introductory or concluding text.
3. DO NOT output any chain-of-thought, reasoning, or inner monologue.
4. YOUR VERY FIRST CHARACTER MUST BE `[` AND YOUR VERY LAST MUST BE `]`.

Each object in the array has:
- pseudonym: string (realistic forum handle, may include numbers/underscores, optionally l33t)
- archetype: one of {[a['name'] for a in ACTOR_ARCHETYPES]}
- specialty: array of 1-2 threat categories from {list(CATEGORIES.keys())}
- rep_score: integer 0-1000 (forum reputation)
- joined_months_ago: integer 6-48
- writing_quirks: array of 2-3 specific quirks
- leet_density: one of "none", "low", "medium", "high"
- known_for: string (one sentence describing what this actor is known for)

EXAMPLE EXPECTED OUTPUT FORMAT:
[
  {{
    "pseudonym": "shadow_broker99",
    "archetype": "veteran_broker",
    "specialty": ["credentials", "pii"],
    "rep_score": 850,
    "joined_months_ago": 36,
    "writing_quirks": ["always starts posts with 'lads,'", "ends with 'no time wasters'"],
    "leet_density": "low",
    "known_for": "Selling high-value corporate credentials."
  }}
]

Make them diverse. Include both high-rep veterans and newer actors. Some specialized, some generalist."""

    raw = call_gen("", prompt, max_tokens=2000)
    raw = re.sub(r"^```json\s*|^```\s*|```$", "", raw, flags=re.MULTILINE).strip()
    
    # Try to find the JSON array block robustly
    try:
        # First naive attempt
        return json.loads(raw)
    except json.JSONDecodeError:
        pass
        
    try:
        # Fallback: extract substring between the first '[' followed by '{' and the last ']'
        match = re.search(r'\[\s*\{.*?\}\s*\]', raw, re.DOTALL)
        if match:
            clean_raw = match.group(0)
            return json.loads(clean_raw)
        else:
            raise ValueError("No JSON array bounds found.")
    except Exception as e:
        print(f"Failed to parse JSON. Try printing just raw json instead.\\nRaw output:\\n{raw}")
        raise


# ─────────────────────────────────────────────
# GENERATION PROMPTS
# ─────────────────────────────────────────────

DARK_WEB_SYSTEM_PROMPT = """You are generating synthetic training data for a cybersecurity threat intelligence classifier.
You will produce realistic-sounding dark web forum posts for academic/research purposes.

DARK WEB POST CONVENTIONS:
- Posts range from 80–400 words depending on category
- Forum structure: usually a title line, then body
- Common patterns: l33t speak (controlled by actor), PGP block references, BTC/XMR pricing
- Org names are partially obfuscated: "m*j*r US b*nk", "F*rt*ne 500 h**lthc*re co."
- Prices in BTC (0.5–50 BTC) or XMR (10–500 XMR), occasionally USD
- Urgency signals: "48hrs only", "limited slots", "auction closes soon"
- Reputation signals: "verified by [forum admin]", "5 star escrow", "10+ successful deals"
- Technical jargon appropriate to category
- NOT gratuitously offensive — focus on the transactional/technical nature of dark web commerce

OUTPUT FORMAT: Return ONLY valid JSON. No markdown, no preamble. 
Schema: {"text": "...", "title": "...", "category": "...", "risk_tier": "...", 
         "breach_indicators": [...], "actor_pseudonym": "...", "price_crypto": "...", 
         "urgency_level": 1-5, "estimated_year": 2024}"""


def build_generation_prompt(category, config, actor, risk_tier, sample_index):
    """Build a specific generation prompt for one sample."""
    
    quirks_str = "; ".join(actor.get("writing_quirks", []))
    
    return f"""Generate one synthetic dark web forum post.

CATEGORY: {category}
DESCRIPTION: {config['description']}
RISK TIER: {risk_tier}
ACTOR PSEUDONYM: {actor['pseudonym']}
ACTOR ARCHETYPE: {actor['archetype']}
ACTOR LEET DENSITY: {actor['leet_density']}
ACTOR WRITING QUIRKS: {quirks_str}
ACTOR KNOWN FOR: {actor.get('known_for', 'general dark web activity')}

REALISM REQUIREMENTS — your post MUST incorporate at least 3 of these:
{chr(10).join(f'- {h}' for h in config['realism_hints'])}

BREACH INDICATORS TO INCLUDE (make them consistent and specific):
{', '.join(config['indicators']) if config['indicators'] else 'none — this is a benign post'}

RISK TIER GUIDANCE:
- CRITICAL: immediate threat, highly specific target, verified data, large scale
- HIGH: credible threat, specific sector, substantial data/impact
- MEDIUM: plausible threat, less specific, unverified claims
- LOW: vague claims, no verification, general/noise

VARIETY HINT (sample #{sample_index}): Make this post stylistically distinct from other posts in this category.
Vary: post length, urgency level, technical depth, pricing approach, proof offered.

CRITICAL INSTRUCTION: You MUST output ONLY valid JSON.
1. DO NOT wrap the JSON in markdown blocks like ```json or ```.
2. DO NOT output any introductory or concluding text.
3. DO NOT output any chain-of-thought, reasoning, or inner monologue.
4. YOUR VERY FIRST CHARACTER MUST BE `{{` AND YOUR VERY LAST MUST BE `}}`."""


# ─────────────────────────────────────────────
# LLM-AS-JUDGE
# ─────────────────────────────────────────────

# def judge_sample(sample):
#     """Score a generated sample for realism and quality. Returns score 1-5."""
#     
#     prompt = f"""You are evaluating synthetic dark web post quality for a cybersecurity research dataset.
# 
# POST TO EVALUATE:
# Title: {sample.get('title', 'N/A')}
# Category: {sample.get('category', 'N/A')}
# Risk Tier: {sample.get('risk_tier', 'N/A')}
# Text: {sample.get('text', '')[:600]}
# 
# Score this post on these criteria (each 1-5):
# 1. realism: Does it sound like an actual dark web forum post? Natural language, appropriate jargon?
# 2. category_fit: Does the content clearly match the stated category?
# 3. risk_alignment: Does the content justify the stated risk tier?
# 4. specificity: Does it include concrete details (prices, volumes, targets, technical specs)?
# 5. distinctiveness: Is it not generic/template-sounding?
# 
# Return ONLY JSON: {{"realism": N, "category_fit": N, "risk_alignment": N, "specificity": N, "distinctiveness": N, "overall": N, "reject_reason": "null or one-line reason if overall < 3"}}"""
# 
#     raw = call_judge(prompt, max_tokens=300)
#     raw = re.sub(r"^```json\s*|^```\s*|```$", "", raw, flags=re.MULTILINE).strip()
#     return json.loads(raw)


# ─────────────────────────────────────────────
# ADVERSARIAL SAMPLE GENERATION
# ─────────────────────────────────────────────

def generate_adversarial_samples(actors, all_samples, n=25):
    """Generate hard negatives and append to all_samples incrementally."""
    
    existing_adv = [s for s in all_samples if s.get("is_adversarial", False)]
    if len(existing_adv) >= n:
        print(f"✓ Already have {len(existing_adv)}/{n} adversarial samples. Skipping.")
        return
    
    adversarial_pairs = [
        ("benign", "credentials", "A forum post that superficially discusses password managers but is actually selling credentials"),
        ("benign", "insider", "A post that looks like a job posting but is recruiting corporate insiders"),
        ("fraud", "pii", "A post that looks like a fraud kit sale but is primarily selling PII"),
        ("ddos", "ransomware", "A stresser ad that hints at ransomware deployment capability"),
        ("credentials", "zero_day", "A credential dump announcement that mentions how credentials were obtained via a zero-day"),
    ]
    
    to_gen = n - len(existing_adv)
    print(f"\nGenerating {to_gen} more adversarial samples (target {n})...")
    
    for i in range(to_gen):
        pair = random.choice(adversarial_pairs)
        surface_cat, true_cat, description = pair
        actor = random.choice(actors)
        
        prompt = f"""Generate a synthetic dark web post for adversarial ML training.

SURFACE APPEARANCE: Looks like a {surface_cat} post
TRUE CATEGORY: {true_cat}
DESCRIPTION: {description}

The post should be ambiguous enough to challenge a classifier, but a careful analyst would identify it as {true_cat}.
Actor: {actor['pseudonym']} ({actor['archetype']})

Return JSON: {{"text": "...", "title": "...", "category": "{true_cat}", "risk_tier": "HIGH", 
"breach_indicators": [], "actor_pseudonym": "{actor['pseudonym']}", 
"price_crypto": "none", "urgency_level": 3, "estimated_year": 2024, "is_adversarial": true, "surface_category": "{surface_cat}"}}"""

        try:
            raw = call_gen(DARK_WEB_SYSTEM_PROMPT, prompt, max_tokens=800)
            raw = re.sub(r"^```json\s*|^```\s*|```$", "", raw, flags=re.MULTILINE).strip()
            
            sample = None
            try:
                sample = json.loads(raw)
            except json.JSONDecodeError:
                match = re.search(r'\{.*\}', raw, re.DOTALL)
                if match:
                    sample = json.loads(match.group(0))
                else:
                    raise ValueError("No JSON object bounds found.")
                    
            sample["id"] = f"adv_{len(existing_adv)+i:03d}_{hashlib.md5(sample['text'].encode()).hexdigest()[:8]}"
            sample["generated_at"] = datetime.now().isoformat()
            
            sample = apply_sample_metadata(sample)
            all_samples.append(sample)
            save_progress(all_samples)
            
            print(f"  ✓ Adv sample {len(existing_adv)+i+1}/{n}: {surface_cat}→{true_cat}")
        except Exception as e:
            print(f"  ✗ Adv sample failed: {e}")
        
        time.sleep(0.5)


# ─────────────────────────────────────────────
# DEDUPLICATION
# ─────────────────────────────────────────────

def cosine_similarity_simple(text1, text2):
    """Simple word-overlap Jaccard similarity for dedup (no heavy ML deps needed here)."""
    words1 = set(text1.lower().split())
    words2 = set(text2.lower().split())
    if not words1 or not words2:
        return 0.0
    intersection = len(words1 & words2)
    union = len(words1 | words2)
    return intersection / union


def deduplicate(samples, threshold=0.65):
    """Remove near-duplicate samples based on text overlap."""
    print(f"\nDeduplicating {len(samples)} samples (threshold={threshold})...")
    kept = []
    removed = 0
    
    for i, sample in enumerate(samples):
        is_dup = False
        for existing in kept:
            sim = cosine_similarity_simple(sample["text"], existing["text"])
            if sim > threshold:
                is_dup = True
                removed += 1
                break
        if not is_dup:
            kept.append(sample)
    
    print(f"  Removed {removed} near-duplicates. Kept {len(kept)} samples.")
    return kept


# ─────────────────────────────────────────────
# MAIN GENERATION LOOP
# ─────────────────────────────────────────────

    return samples

def save_progress(samples):
    """Save current progress to data/synthetic_feed.json."""
    with open("data/synthetic_feed.json", "w") as f:
        json.dump(samples, f, indent=2)

def apply_sample_metadata(s):
    """Apply realistic forum metadata to a single sample."""
    # Timestamp
    base = datetime.now() - timedelta(days=540)
    offset_days = random.randint(0, 540)
    offset_hours = random.randint(0, 23)
    s["forum_timestamp"] = (base + timedelta(days=offset_days, hours=offset_hours)).isoformat()
    
    # Engagement
    s["reply_count"] = random.choices(
        [0, random.randint(1, 5), random.randint(6, 20), random.randint(21, 80)],
        weights=[0.35, 0.35, 0.20, 0.10]
    )[0]
    s["view_count"] = s["reply_count"] * random.randint(8, 40) + random.randint(5, 50)
    s["is_verified_seller"] = random.random() < 0.25
    s["has_escrow"] = s["category"] not in ["benign", "insider"] and random.random() < 0.40
    
    # Subforum
    s["subforum"] = {
        "credentials": "market/dumps",
        "ransomware": "market/malware",
        "zero_day": "market/exploits",
        "fraud": "market/fraud",
        "pii": "market/data",
        "ddos": "market/services",
        "insider": "market/access",
        "benign": "general/offtopic"
    }.get(s.get("category", "benign"), "general")
    return s

def generate_category_samples(category, config, actors, target_count, all_samples):
    """Generate samples for one category and append to all_samples incrementally."""
    
    existing_in_cat = [s for s in all_samples if s.get("category") == category and not s.get("is_adversarial", False)]
    already_have = len(existing_in_cat)
    to_generate = target_count - already_have
    
    if to_generate <= 0:
        print(f"✓ Category {category} already has {already_have}/{target_count} samples. Skipping.")
        return
    
    print(f"\n{'─'*50}")
    print(f"Generating: {category} ({to_generate} more needed for {target_count})")
    print(f"{'─'*50}")
    
    attempts = 0
    max_attempts = to_generate * 2
    
    # Build risk tier list based on distribution for the REMAINING samples
    risk_tiers = []
    for tier, prob in config["risk_distribution"].items():
        needed_for_tier = int(prob * target_count)
        have_for_tier = len([s for s in existing_in_cat if s.get("risk_tier") == tier])
        top_up = max(0, needed_for_tier - have_for_tier)
        risk_tiers.extend([tier] * (top_up + 2)) # Small buffer
    
    if not risk_tiers:
        risk_tiers = list(config["risk_distribution"].keys())
    random.shuffle(risk_tiers)
    
    new_count = already_have
    while new_count < target_count and attempts < max_attempts:
        actor = random.choice([a for a in actors 
                               if category in a.get("specialty", [category]) 
                               or random.random() < 0.3])
        
        risk_tier = risk_tiers[attempts % len(risk_tiers)]
        prompt = build_generation_prompt(category, config, actor, risk_tier, new_count)
        
        try:
            raw = call_gen(DARK_WEB_SYSTEM_PROMPT, prompt, max_tokens=900)
            raw = re.sub(r"^```json\s*|^```\s*|```$", "", raw, flags=re.MULTILINE).strip()
            
            sample = None
            try:
                sample = json.loads(raw)
            except json.JSONDecodeError:
                match = re.search(r'\{.*\}', raw, re.DOTALL)
                if match:
                    sample = json.loads(match.group(0))
                else:
                    raise ValueError("No JSON object bounds found.")
            
            # Enforce correct category/tier
            sample["category"] = category
            sample["risk_tier"] = risk_tier
            sample["id"] = f"{category[:3]}_{new_count:04d}_{hashlib.md5(sample['text'].encode()).hexdigest()[:8]}"
            sample["generated_at"] = datetime.now().isoformat()
            sample["actor_rep"] = next((a["rep_score"] for a in actors if a["pseudonym"] == actor["pseudonym"]), 0)
            
            # Metadata & Save
            sample = apply_sample_metadata(sample)
            all_samples.append(sample)
            save_progress(all_samples)
            
            new_count += 1
            print(f"  ✓ [{new_count:3d}/{target_count}] risk={risk_tier:8s} actor={actor['pseudonym']}")
        
        except Exception as e:
            print(f"  ✗ Error on attempt {attempts+1}: {e}")
        
        attempts += 1
        time.sleep(0.4)


def add_synthetic_timestamps(samples):
    """Add realistic timestamps spread over the past 18 months."""
    base = datetime.now() - timedelta(days=540)
    for s in samples:
        offset_days = random.randint(0, 540)
        offset_hours = random.randint(0, 23)
        s["forum_timestamp"] = (base + timedelta(days=offset_days, hours=offset_hours)).isoformat()
    return samples


def add_forum_metadata(samples):
    """Add realistic forum metadata fields."""
    for s in samples:
        s["reply_count"] = random.choices(
            [0, random.randint(1, 5), random.randint(6, 20), random.randint(21, 80)],
            weights=[0.35, 0.35, 0.20, 0.10]
        )[0]
        s["view_count"] = s["reply_count"] * random.randint(8, 40) + random.randint(5, 50)
        s["is_verified_seller"] = random.random() < 0.25
        s["has_escrow"] = s["category"] not in ["benign", "insider"] and random.random() < 0.40
        s["subforum"] = {
            "credentials": "market/dumps",
            "ransomware": "market/malware",
            "zero_day": "market/exploits",
            "fraud": "market/fraud",
            "pii": "market/data",
            "ddos": "market/services",
            "insider": "market/access",
            "benign": "general/offtopic"
        }.get(s.get("category", "benign"), "general")
    return samples


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────

def main():
    print("=" * 60)
    print("EVENT HORIZON — Synthetic Dataset Generator")
    print("=" * 60)
    
    # Step 1: Generate actor pool
    if os.path.exists("data/actors.json"):
        print("\n✓ Loaded existing actor character sheets from data/actors.json")
        with open("data/actors.json", "r") as f:
            actors = json.load(f)
    else:
        actors = generate_actor_pool(n=20)
        print(f"\n✓ Generated {len(actors)} actor character sheets")
        with open("data/actors.json", "w") as f:
            json.dump(actors, f, indent=2)
    
    # Step 2: Load existing samples or start fresh
    all_samples = []
    if os.path.exists("data/synthetic_feed.json"):
        try:
            with open("data/synthetic_feed.json", "r") as f:
                all_samples = json.load(f)
            print(f"\n✓ Loaded {len(all_samples)} existing samples from data/synthetic_feed.json")
        except Exception as e:
            print(f"⚠ Could not load existing data: {e}. Starting fresh.")
    
    # Step 3: Generate per-category samples (Incremental)
    for category, config in CATEGORIES.items():
        generate_category_samples(category, config, actors, config["count"], all_samples)
    
    # Step 4: Generate adversarial samples (Incremental)
    generate_adversarial_samples(actors, all_samples, n=25)
    
    # Step 5: Final Deduplication
    all_samples = deduplicate(all_samples, threshold=0.65)
    
    # Step 5: Deduplicate
    all_samples = deduplicate(all_samples, threshold=0.65)
    
    # Step 6: Shuffle
    random.shuffle(all_samples)
    
    # Step 7: Print stats
    print("\n" + "=" * 60)
    print("DATASET STATISTICS")
    print("=" * 60)
    from collections import Counter
    cat_counts = Counter(s["category"] for s in all_samples)
    tier_counts = Counter(s["risk_tier"] for s in all_samples)
    
    print("\nSamples per category:")
    for cat, count in sorted(cat_counts.items()):
        print(f"  {cat:15s}: {count:4d}")
    
    print("\nSamples per risk tier:")
    for tier in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        print(f"  {tier:10s}: {tier_counts.get(tier, 0):4d}")
    
    print(f"\nTotal samples: {len(all_samples)}")
    
    # avg_quality = sum(s.get("quality_scores", {}).get("overall", 0) for s in all_samples) / max(len(all_samples), 1)
    # print(f"Avg quality score: {avg_quality:.2f}/5.0")
    
    # Step 8: Save full dataset
    with open("data/synthetic_feed.json", "w") as f:
        json.dump(all_samples, f, indent=2)
    print(f"\n✓ Saved data/synthetic_feed.json ({len(all_samples)} samples)")
    
    # Step 9: Train/val split (80/20, stratified)
    from collections import defaultdict
    by_cat = defaultdict(list)
    for s in all_samples:
        by_cat[s["category"]].append(s)
    
    train, val = [], []
    for cat, items in by_cat.items():
        random.shuffle(items)
        split = int(len(items) * 0.8)
        train.extend(items[:split])
        val.extend(items[split:])
    
    random.shuffle(train)
    random.shuffle(val)
    
    with open("data/train_split.json", "w") as f:
        json.dump(train, f, indent=2)
    with open("data/val_split.json", "w") as f:
        json.dump(val, f, indent=2)
    
    print(f"✓ Saved data/train_split.json ({len(train)} samples)")
    print(f"✓ Saved data/val_split.json ({len(val)} samples)")
    print("\n✅ Dataset generation complete!")


if __name__ == "__main__":
    main()
