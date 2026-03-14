# DNS-filtration-system

A streaming data pipeline that ingests simulated DNS query logs. Instead of relying on traditional static blocklists, it flags high-entropy or unusually long domain requests and passes them to an LLM API. The AI evaluates if the subdomain string is likely encoding stolen data (e.g., admin-pwd-hash.attacker.com) and outputs a structured threat analysis.

