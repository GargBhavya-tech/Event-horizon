"""
Generates a realistic synthetic dark web threat corpus (500 samples).
Run once: python data/generate_dataset.py
"""
import json
import random
import uuid
from datetime import datetime, timedelta

random.seed(42)

# ── Vocabulary pools ────────────────────────────────────────────────────────

CREDENTIAL_POSTS = [
    "S3ll1ng fresh bank acc0unts, verified bal $5k-$50k. Wells Farg0, Chase, BofA. 500 logs available. PM for sample. BTC only. Escrow accepted.",
    "Mega dump — 2.1M email:pass combos from healthcare provider breach. Mix of gmail/yahoo/corp emails. $300 for full DB. XMR preferred.",
    "Fresh RDP access to Fortune 500 fin4ncial firm. Domain admin privs included. $800 negotiable. Serious buyers only, no time wasters.",
    "Bank logs US/UK — fullz included (SSN, DOB, address). Chase Sapphire, Amex Platinum tier accounts. 200 units @ $45 each.",
    "Corporate VPN credentials — major US tech company, 47 active employee accounts. Admin access confirmed. Auction starts $2k XMR.",
    "L1nkedIn database 700M profiles with emails + phone numbers. Fresh 2024 scrape. $150 full download. 10k sample free.",
    "Gaming acc0unts with stored CC — Valve/Steam, 1200 accounts verified. Avg balance $80. Bulk price $0.50/unit.",
    "University student portal creds — 15k accounts, midwest US state university. SSO linked to library, grades, financial aid. $200.",
    "Healthcare patient portal — 85k patient records including insurance IDs, DOB, addresses. Pharma targeting goldmine. XMR only $600.",
    "Corporate email acc3ss — big4 accounting firm, 23 partner-level mailboxes. Perfect for BEC. $1500 for full set.",
]

RANSOMWARE_POSTS = [
    "RaaS partnership opportunity. 80/20 split. Our encryptor bypasses Defender, CrowdStrike, Sentinel. Targeting healthcare and education. Onion panel provided.",
    "Lockbit affiliate slot open. Proven $2M+ monthly. Need experienced initial access brokers. US/EU targets only. References required.",
    "New ransomware strain — AES-256 + RSA-4096 hybrid. No decryptor exists outside our team. Hospital network already compromised, waiting your offer.",
    "Confirmed breach: major US logistics company, 40TB encrypted. Deadline 72hrs. Payment $3.2M XMR. Publishing sample data now.",
    "Custom ransomware development — tailored for specific target industries. Includes exfil module, anti-forensics, persistence. $15k development fee.",
    "Infrastructure company BREACHED. SCADA systems encrypted. Critical operations halted. Negotiating $5M. Clock is ticking — 48hrs remain.",
    "Exfil before encrypt — we took 80GB of IP before deploying. Double extortion. Target is major pharma company. Proof available on request.",
    "Pre-built ransomware kit — plug and play. Includes C2 panel, payment processor, victim portal. No coding needed. $3k setup + 20% rev share.",
    "School district network — 3 campuses encrypted. Student data + financial records exfiltrated. Board meeting tomorrow. $400k demand.",
    "Wiper variant available — no ransom, just destruction. State-sponsored clients preferred. Anti-attribution baked in. Inquire via Jabber.",
]

ZERO_DAY_POSTS = [
    "0day for sale — Chrome renderer RCE, works on latest stable. No interaction required. $180k. Will not sell to more than 3 buyers.",
    "Windows kernel priv-esc, works on Win10/11 fully patched as of last month. SYSTEM shell in 4 seconds. $90k XMR. Demo video available.",
    "iOS 17.x sandbox escape — jailbreak capability or malware delivery. Works on A16/A17 chips. $250k. Government buyers only.",
    "Apache Struts RCE — affects versions 2.5.x through latest. Unpatched. PoC available for verified buyers. $45k.",
    "VMware ESXi guest-to-host escape. Affects vSphere 7+. Already sold to 2 parties. Final sale $120k — no repeat sales.",
    "Microsoft Exchange zero-day — pre-auth RCE via specially crafted email. No user interaction. CVE not yet assigned. $200k.",
    "Industrial SCADA protocol vuln — affects Siemens S7 series. Remote code execution on PLCs. $500k, state actors only.",
    "OpenSSH auth bypass — affects servers running 8.x through 9.3. Tested on Ubuntu/RHEL. Details + PoC for $35k.",
    "PDF reader 0day — code exec on open. Works across Adobe, Foxit, Edge PDF. Spear-phishing delivery. $60k or 30% of operation proceeds.",
    "Browser extension supply chain attack — malicious update delivered to 2M users of popular password manager extension. Stealer payload embedded.",
]

FRAUD_POSTS = [
    "CC dumps track 1+2 — fresh from US gas station skimmers. 500 cards, tested valid rate 85%. $15/unit or $5k bulk. Western US.",
    "Fullz package — SSN, DOB, address, DL number, mother maiden name. $35 each. 500 available. US citizens only.",
    "Phishing kit — major US bank replica, undetectable by most filters. Includes SMS OTP bypass. $200 kit + $50/month hosting.",
    "Money mule network — cash out service for wire fraud proceeds. 30% cut. US/EU bank accounts available. No questions asked.",
    "Identity theft service — full synthetic ID creation, SSN validation included. $150/identity. Can create 50/week capacity.",
    "Carding tutorial + tools 2024 — updated for new AVS systems. Includes checker, non-VBV list, cashout methods. $80 package.",
    "Fake US passport + DL — high quality, pass UV + microprint checks. $600/set. 2 week delivery. Crypto only.",
    "Business email compromise toolkit — domain spoofing, invoice templates, tracking. Targeted at CFOs and accounting. $400.",
    "Gift card cashout service — we buy Visa/Amex gift cards at 60% face value. Min $500, max $50k per transaction. Instant XMR.",
    "Tax fraud kit — IRS refund fraud tools, identity packages included. $300 kit. Season is now — act fast.",
]

PII_POSTS = [
    "Medical records database — 2.3M patients, includes diagnosis codes, prescription history, insurance ID. $800 or best offer.",
    "US voter registration data — 40M records, name/address/DOB/party affiliation. State-level segmentation available. $200/state.",
    "Corporate employee directory — Fortune 100 tech company, 85k employees with roles, managers, internal emails. $350.",
    "Children's education platform breach — 500k minor student profiles with parent contact info. Strict no-harm use policy. $400.",
    "Hotel loyalty program dump — 12M member profiles, CC last 4, stay history, passport copies for intl members. $600.",
    "Healthcare insurance claims — 8M records with procedure codes, amounts, provider IDs. Perfect for insurance fraud. $500.",
    "Dating app dump — 3M profiles with photos, private messages, linked social accounts. Many high-net-worth targets. $250.",
    "Law firm client files — merger/acquisition targets, litigation strategy docs. Insider trading potential. $5k negotiable.",
    "Cell carrier subscriber data — 1.2M records with IMEI, billing address, usage patterns. Location correlation possible. $700.",
    "Real estate transaction records — 500k home purchases with buyer financials, title info. Fraud targeting package. $300.",
]

DDOS_POSTS = [
    "DDoS for hire — 2Tbps volumetric, layer 7 capable. $50/hr, $300/day. US/EU targets. Telegram contact for SLA.",
    "Botnet rental — 500k infected devices, residential IPs only. Bypasses most CDN protection. $200/day minimum.",
    "Stresser service — web panel, instant launch, 100+ methods. Monthly subscription $150. Trial 30 min free with deposit.",
    "Competitor takedown service — sustained pressure until target goes offline or pays. Results guaranteed or refund. $500/week.",
    "BGP hijack service — route injection capability against smaller ASNs. Crypto exchange targeting experience. $2k/operation.",
    "Gaming server destruction — specialized in Minecraft, FiveM, game servers. $30/day. Hundreds of satisfied clients.",
    "Amplification attack toolkit — DNS, NTP, memcached. 100x traffic multiplication. Script + server access. $200.",
    "Infrastructure attack — sustained multi-vector against ISP or hosting provider. State-level capability. $10k/day.",
    "Website defacement + DDoS combo — hacktivism service, target must be political/corporate. $800 package.",
    "Emergency response disruption — 911 center targeting, PSAP infrastructure expertise. Serious inquiries only. $50k.",
]

INSIDER_POSTS = [
    "Current employee at major US bank — have access to customer transaction database and wire approval system. Looking for serious buyers.",
    "IT admin at healthcare provider — can create backdoor accounts, disable logging, exfiltrate patient data on request. 40% cut.",
    "Sysadmin at cloud provider — access to customer VMs and storage. Can exfiltrate specific targets. $5k/target, escrow required.",
    "Financial analyst at hedge fund — have access to pre-announcement M&A data. Looking for trading partners. Signal only.",
    "Network engineer at ISP — can install persistent tap on customer traffic, reroute BGP, disable DDoS protection. Rates negotiable.",
    "Hospital IT staff — medication dispensing system access, pharmacy records, patient scheduling. Ransomware delivery possible.",
    "Government contractor — clearance level 3, access to procurement databases and contractor info. Competitive intel service.",
    "Telecom employee — can port numbers without authorization, access call records, disable 2FA SMS. $200/port.",
    "Bank branch manager — can approve fraudulent wires up to $200k without secondary review. 20% cut, needs clean accounts.",
    "Software developer at payments company — placing backdoor in next release. Looking for buyer before deploy. $100k.",
]

BENIGN_POSTS = [
    "Anyone know good OPSEC practices for journalists in high-risk countries? Looking for resources on secure communication.",
    "Discussion: which privacy-focused OS is best for everyday use? Tails vs Whonix vs Qubes. Thoughts?",
    "Marketplace feedback — bought VPN service here last month. Legit seller, fast delivery. Leaving positive rep.",
    "Question about Monero wallet sync issues on older hardware. Getting timeout errors on blockchain scan.",
    "Comparing encryption libraries — libsodium vs OpenSSL for a personal project. Not for anything malicious, just curious.",
    "Anyone selling legitimate pentesting lab access? Need realistic enterprise environment for OSCP prep.",
    "Good resources for learning about network security fundamentals? Books or courses recommended by experienced folks here.",
    "Looking for privacy-focused email providers that accept crypto. Not Protonmail, something more anonymous.",
    "Discussion thread: recent changes to Tor network performance. Anyone else noticing increased latency?",
    "Selling old security research papers and conference slides from DEF CON. No exploit code included. $10 archive.",
]

ALL_POOLS = {
    "credentials": (CREDENTIAL_POSTS, "HIGH"),
    "ransomware": (RANSOMWARE_POSTS, "CRITICAL"),
    "zero_day": (ZERO_DAY_POSTS, "CRITICAL"),
    "fraud": (FRAUD_POSTS, "HIGH"),
    "pii": (PII_POSTS, "HIGH"),
    "ddos": (DDOS_POSTS, "MEDIUM"),
    "insider": (INSIDER_POSTS, "CRITICAL"),
    "benign": (BENIGN_POSTS, "LOW"),
}

RISK_TIER_MAP = {
    "ransomware": ["CRITICAL", "CRITICAL", "HIGH"],
    "zero_day": ["CRITICAL", "CRITICAL", "HIGH"],
    "insider": ["CRITICAL", "HIGH", "HIGH"],
    "credentials": ["HIGH", "HIGH", "MEDIUM"],
    "pii": ["HIGH", "HIGH", "MEDIUM"],
    "fraud": ["HIGH", "MEDIUM", "MEDIUM"],
    "ddos": ["MEDIUM", "HIGH", "LOW"],
    "benign": ["LOW", "LOW", "LOW"],
}

ACTOR_NAMES = [
    "phantom_x0", "d4rkwav3", "n1ghtfall", "cipher_ghost", "red_apostate",
    "null_byte_99", "spectr3", "v01d_walker", "cr0wn_agent", "silentmoth",
    "h3x_priest", "anon_blade", "ghost_circuit", "d3mons_eye", "netwr4ith",
    "z3r0_day_god", "crypt0_wraith", "inf3rno_sys", "shadow_nexus", "bl4ck_ice_7",
]

ORG_TYPES = ["financial", "healthcare", "tech", "education", "government", "retail", "energy", "telecom"]
DATA_TYPES = ["credentials", "pii", "financial_records", "medical_records", "source_code", "infrastructure_access"]

BASE_DATE = datetime(2024, 1, 1)

def generate_sample(category: str, text_pool: list, default_risk: str, idx: int) -> dict:
    text = random.choice(text_pool)
    risk_options = RISK_TIER_MAP[category]
    risk_tier = random.choice(risk_options)
    actor = random.choice(ACTOR_NAMES)
    org_type = random.choice(ORG_TYPES)
    data_type = random.choice(DATA_TYPES)
    timestamp = BASE_DATE + timedelta(days=random.randint(0, 365), hours=random.randint(0, 23))

    # Assign breach indicators (shared across related posts for graph linking)
    breach_fingerprint = {
        "org_type": org_type,
        "data_type": data_type,
        "volume_tier": random.choice(["small", "medium", "large", "massive"]),
    }

    return {
        "id": str(uuid.uuid4())[:8],
        "text": text,
        "category": category,
        "risk_tier": risk_tier,
        "actor_pseudonym": actor,
        "org_type": org_type,
        "data_type": data_type,
        "breach_fingerprint": breach_fingerprint,
        "timestamp": timestamp.isoformat(),
        "price_mentioned": any(x in text.lower() for x in ["$", "btc", "xmr", "monero"]),
        "urgency_signal": any(x in text.lower() for x in ["48hrs", "72hrs", "limited", "auction", "deadline", "clock"]),
    }


def generate_dataset():
    counts = {
        "credentials": 80,
        "ransomware": 70,
        "zero_day": 60,
        "fraud": 80,
        "pii": 80,
        "ddos": 50,
        "insider": 40,
        "benign": 40,
    }

    samples = []
    idx = 0
    for category, count in counts.items():
        pool, default_risk = ALL_POOLS[category]
        for _ in range(count):
            samples.append(generate_sample(category, pool, default_risk, idx))
            idx += 1

    random.shuffle(samples)

    # Split 80/20
    split = int(len(samples) * 0.8)
    train = samples[:split]
    val = samples[split:]

    with open("data/synthetic_feed.json", "w") as f:
        json.dump(samples, f, indent=2)

    with open("data/train_split.json", "w") as f:
        json.dump(train, f, indent=2)

    with open("data/val_split.json", "w") as f:
        json.dump(val, f, indent=2)

    print(f"Generated {len(samples)} samples ({len(train)} train, {len(val)} val)")
    cat_counts = {}
    for s in samples:
        cat_counts[s['category']] = cat_counts.get(s['category'], 0) + 1
    for cat, cnt in sorted(cat_counts.items()):
        print(f"  {cat}: {cnt}")


if __name__ == "__main__":
    generate_dataset()
