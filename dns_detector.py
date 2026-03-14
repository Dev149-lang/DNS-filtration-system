import math
import os
import json
import time
import google.generativeai as genai
from dotenv import load_dotenv

load_dotenv()

genai.configure(api_key=os.environ.get("GEMINI_API_KEY"))
model = genai.GenerativeModel('gemini-2.5-flash') # Fast, efficient model

# --- 1. PRE-FILTERING (HEURISTICS) ---
def calculate_entropy(string):
    """Calculates Shannon entropy to detect random-looking strings."""
    prob = [float(string.count(c)) / len(string) for c in dict.fromkeys(list(string))]
    entropy = - sum(p * math.log(p, 2) for p in prob)
    return entropy

def is_suspicious(domain, min_length=45, min_entropy=4.0):
    """Flags domain if it's unusually long or has high entropy."""
    # Strip common TLDs to focus on the subdomain
    core_domain = domain.replace('.com', '').replace('.net', '').replace('.org', '')
    
    if len(core_domain) > min_length:
        return True, "Length"
    if calculate_entropy(core_domain) > min_entropy:
        return True, "Entropy"
    return False, "Clean"

# --- 2. LLM THREAT ANALYSIS ---
def analyze_with_llm(domain):
    """Passes the flagged domain to the LLM for structured analysis."""
    prompt = f"""
    Analyze the following DNS query for potential data exfiltration. 
    Threat actors often encode stolen data (like passwords or IP addresses) in subdomains (e.g., base64 encoding).
    
    Domain: {domain}
    
    Respond strictly in valid JSON format with the following keys:
    - "is_threat": boolean (true/false)
    - "confidence": integer (1-10)
    - "extracted_pattern": string (what looks like the encoded data, if any)
    - "reasoning": string (brief explanation of your verdict)
    """
    
    try:
        response = model.generate_content(prompt)
        # Clean up markdown formatting if the LLM includes it
        clean_json = response.text.strip('`').replace('json\n', '')
        return json.loads(clean_json)
    except Exception as e:
        return {"error": str(e)}

# --- 3. STREAMING PIPELINE SIMULATION ---
def run_pipeline():
    print("Starting LLM-Based DNS Exfiltration Pipeline...\n" + "-"*50)
    
    # Simulated incoming DNS logs
    mock_dns_stream = [
        "google.com",
        "api.weather.net",
        "admin-pwd-hash-1a2b3c4d5e.attacker-server.com", # Obvious exfiltration
        "update.windows.com",
        "cGFzc3dvcmQxMjM=.malicious-domain.org", # Base64 encoded 'password123'
        "fonts.googleapis.com",
        "v1-telemetry-data-992837482374.legit-app.com" # False positive test
    ]
    
    for query in mock_dns_stream:
        print(f"Ingesting: {query}")
        
        # Phase 1: Heuristic Filter
        suspicious, reason = is_suspicious(query)
        
        if suspicious:
            print(f" ⚠️ FLAGGED by {reason} Filter. Sending to LLM...")
            
            # Phase 2: LLM Verification
            analysis = analyze_with_llm(query)
            print(f" 🤖 LLM Verdict: {json.dumps(analysis, indent=2)}")
        else:
            print(" ✅ PASSED (Normal Traffic)")
            
        print("-" * 50)
        time.sleep(1) # Simulate streaming delay

if __name__ == "__main__":
    run_pipeline()