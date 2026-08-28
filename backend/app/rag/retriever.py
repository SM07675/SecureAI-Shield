"""
SecureAI Shield — RAG Retriever
Retrieves cybersecurity knowledge base chunks for grounding AI Copilot answers.
"""

from typing import List, Dict, Any
from app.utils.logger import get_logger

logger = get_logger("rag_retriever")

# Built-in structured knowledge base (OWASP, MITRE ATT&CK, Playbooks)
BUILTIN_KNOWLEDGE_DOCS = [
    {
        "id": "MITRE-T1566",
        "title": "MITRE ATT&CK T1566: Phishing",
        "category": "mitre_attack",
        "content": "Phishing involves sending fraudulent communications designed to trick victims into downloading malware, disclosing sensitive credentials, or redirecting to malicious infrastructure. Common mitigation includes multi-factor authentication, email filtering, domain reputation checking, and heuristic URL analysis.",
    },
    {
        "id": "MITRE-T1566.002",
        "title": "MITRE ATT&CK T1566.002: Spearphishing Link",
        "category": "mitre_attack",
        "content": "Adversaries send malicious links via web or email to lure targets into credential harvest pages. Defensive controls should inspect URL obfuscation, punycode lookalikes, suspicious TLDs, and recent domain registration dates.",
    },
    {
        "id": "OWASP-A07",
        "title": "OWASP Top 10 A07: Identification and Authentication Failures",
        "category": "owasp",
        "content": "Authentication vulnerabilities permit attackers to compromise passwords, keys, or session tokens. Countermeasures include enforcing MFA, brute-force rate limiting, and anomaly-based behavioral monitoring.",
    },
    {
        "id": "PLAYBOOK-PHISH-01",
        "title": "SOC Incident Response Playbook: High-Risk Phishing Containment",
        "category": "playbook",
        "content": "Step 1: Isolate browser tab and block target domain. Step 2: Extract IOCs (domain, IP, URL hashes) and query Threat Intel. Step 3: Check if credentials were submitted. If yes, trigger password reset and revoke active sessions. Step 4: Add indicator to perimeter blocklists. Step 5: Document incident timeline and notify team.",
    },
]


class RAGRetriever:
    """Retrieves relevant security guidelines and MITRE/OWASP context."""

    def search_knowledge_base(self, query: str, top_k: int = 3) -> List[Dict[str, Any]]:
        """Keyword/similarity search across security knowledge documents."""
        query_words = set(query.lower().split())
        scored_docs = []

        for doc in BUILTIN_KNOWLEDGE_DOCS:
            text = (doc["title"] + " " + doc["content"]).lower()
            matches = sum(1 for word in query_words if word in text)
            if matches > 0:
                scored_docs.append((matches, doc))

        scored_docs.sort(key=lambda x: x[0], reverse=True)

        if not scored_docs:
            return BUILTIN_KNOWLEDGE_DOCS[:top_k]

        return [doc for _, doc in scored_docs[:top_k]]


rag_retriever = RAGRetriever()
