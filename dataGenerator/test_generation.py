"""
Event Horizon — Generation Smoke Test
Validates Gemma 4 (generation) + Llama 3.3 70B (judge) before full run.

Usage:
  export GOOGLE_API_KEY=...
  export GROQ_API_KEY=...
  python test_generation.py
"""

import os, json, re, sys
import google.generativeai as genai
from groq import Groq

genai.configure(api_key=os.environ["GOOGLE_API_KEY"])
gen_model    = genai.GenerativeModel("gemma-2-27b-it")
judge_client = Groq(api_key=os.environ["GROQ_API_KEY"])

DARK_WEB_SYSTEM = """You are generating synthetic training data for a cybersecurity threat intelligence classifier.
Produce realistic dark web forum posts for academic/research purposes.
Return ONLY valid JSON. No markdown, no preamble.
Schema: {"text": "...", "title": "...", "category": "...", "risk_tier": "...",
         "breach_indicators": [...], "actor_pseudonym": "...", "price_crypto": "...",
         "urgency_level": 1, "estimated_year": 2024}"""

def clean_json(raw):
    return re.sub(r"^```json\s*|^```\s*|```$", "", raw.strip(), flags=re.MULTILINE).strip()

def call_gen(system, user, max_tokens=800):
    combined = f"{system}\n\n{user}" if system else user
    resp = gen_model.generate_content(
        combined,
        generation_config=genai.types.GenerationConfig(max_output_tokens=max_tokens, temperature=0.9)
    )
    return resp.text.strip()

def call_judge(user, max_tokens=300):
    resp = judge_client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        max_tokens=max_tokens,
        temperature=0.2,
        messages=[{"role": "user", "content": user}]
    )
    return resp.choices[0].message.content.strip()

def run_tests():
    print("=" * 55)
    print("  Event Horizon — Smoke Test")
    print(f"  Gen  : Gemma 4 31B  (Google AI Studio)")
    print(f"  Judge: Llama 3.3 70B (Groq)")
    print("=" * 55)

    all_pass = True

    # Test 1: Actor generation
    print("\n[1/3] Actor generation — Gemma 4")
    print("─" * 40)
    try:
        prompt = """Generate 3 dark web forum actor pseudonyms. Return ONLY a JSON array.
Each object: {"pseudonym": "...", "archetype": "veteran_broker", "specialty": ["credentials"],
              "rep_score": 450, "writing_quirks": ["terse", "no punctuation"],
              "leet_density": "low", "known_for": "one sentence"}"""
        raw = call_gen("", prompt, max_tokens=600)
        parsed = json.loads(clean_json(raw))
        assert isinstance(parsed, list) and len(parsed) >= 2
        print(f"  ✅ Returned {len(parsed)} actors")
        for a in parsed:
            print(f"     • {a.get('pseudonym','?')} — {a.get('known_for','?')[:60]}")
    except Exception as e:
        print(f"  ❌ FAILED: {e}")
        all_pass = False

    # Test 2: Sample generation
    print("\n[2/3] Sample generation — Gemma 4")
    print("─" * 40)
    raw2 = ""
    try:
        prompt = """Generate one synthetic dark web forum post.
CATEGORY: credentials
RISK TIER: CRITICAL
ACTOR: xX_d4rk_br0k3r_Xx (veteran_broker, low leet, terse style)
REQUIREMENTS: include record count, partial org name obfuscation, BTC price, data freshness.
Return JSON only. No markdown."""
        raw2 = call_gen(DARK_WEB_SYSTEM, prompt, max_tokens=700)
        sample = json.loads(clean_json(raw2))
        assert "text" in sample and len(sample["text"]) > 80
        print(f"  ✅ Generated sample — {len(sample['text'].split())} words")
        print(f"     Title  : {sample.get('title','?')}")
        print(f"     Price  : {sample.get('price_crypto','?')}")
        print(f"     Preview: {sample['text'][:160]}...")
    except Exception as e:
        print(f"  ❌ FAILED: {e}")
        print(f"     Raw: {raw2[:400]}")
        all_pass = False

    # Test 3: Quality judge
    print("\n[3/3] Quality judge — Llama 3.3 70B")
    print("─" * 40)
    raw3 = ""
    try:
        judge_prompt = """Evaluate this synthetic dark web post for a cybersecurity research dataset.

Title: "6.2M verified banking credentials - fresh 0-day breach"
Category: credentials  Risk Tier: CRITICAL
Text: "selling fresh dump from major US f*n*nc**l institution. 6.2m records verified working.
fields: email, pw hash (bcrypt), ssn, dob, routing#. obtained last week via 0day.
price: 3.2 btc full db. escrow accepted. no time wasters."

Return ONLY JSON:
{"realism": N, "category_fit": N, "risk_alignment": N, "specificity": N, "distinctiveness": N,
 "overall": N, "reject_reason": "null or brief reason if overall < 3"}"""
        raw3 = call_judge(judge_prompt)
        scores = json.loads(clean_json(raw3))
        assert "overall" in scores and 1 <= int(scores["overall"]) <= 5
        print(f"  ✅ Judge returned scores")
        for k, v in scores.items():
            if k != "reject_reason":
                print(f"     {k:18s}: {v}/5  {'█' * int(v)}")
    except Exception as e:
        print(f"  ❌ FAILED: {e}")
        print(f"     Raw: {raw3[:400]}")
        all_pass = False

    print("\n" + "=" * 55)
    if all_pass:
        print("  ✅ All tests passed!")
        print("  Ready: python generate_dataset.py")
        print("\n  Estimated full run:")
        print("    ~1100 gen calls  (Gemma 4,  free tier)")
        print("    ~1100 judge calls (Llama 70B, free tier)")
        print("    ~25-40 min at 0.4s throttle — $0 cost")
    else:
        print("  ❌ Fix failures above before full run.")
        sys.exit(1)
    print("=" * 55)

if __name__ == "__main__":
    run_tests()
