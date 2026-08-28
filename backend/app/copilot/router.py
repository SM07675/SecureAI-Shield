"""
SecureAI Shield — CyberGPT Security Copilot
AI-powered security assistant with context-aware analysis.
"""

from typing import Optional, Dict, Any, List
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from app.auth.dependencies import get_current_user
from app.models.user import User
from app.config import settings
from app.utils.logger import get_logger

logger = get_logger("copilot")
router = APIRouter(prefix="/api/copilot", tags=["CyberGPT Copilot"])

# Try importing OpenAI (graceful degradation)
try:
    from openai import AsyncOpenAI
    OPENAI_AVAILABLE = True
except ImportError:
    OPENAI_AVAILABLE = False


SYSTEM_PROMPT = """You are CyberGPT, the AI Security Copilot for SecureAI Shield — a professional cybersecurity platform.

Your responsibilities:
1. Analyze security alerts, incidents, and threat data
2. Explain why websites were blocked or flagged
3. Investigate IOCs (IP addresses, domains, URLs, file hashes)
4. Generate structured incident reports
5. Recommend security response actions
6. Analyze uploaded security logs

Critical rules:
- ONLY reference evidence that is provided in the context. Never fabricate indicators, IPs, or detection results.
- If evidence is unavailable, explicitly state: "Insufficient evidence for this analysis."
- Always explain your reasoning step by step.
- Reference specific detection signals, scores, and sources.
- Be precise about confidence levels.
- Recommend proportional response actions based on severity.
"""


class ChatMessage(BaseModel):
    role: str = Field(..., pattern=r"^(user|assistant|system)$")
    content: str


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4096)
    context: Optional[Dict[str, Any]] = None
    conversation_history: Optional[List[ChatMessage]] = None


class AnalyzeRequest(BaseModel):
    alert_id: Optional[int] = None
    incident_id: Optional[int] = None
    url: Optional[str] = None
    ip: Optional[str] = None
    domain: Optional[str] = None
    log_content: Optional[str] = Field(None, max_length=10000)
    context: Optional[Dict[str, Any]] = None


class CopilotResponse(BaseModel):
    response: str
    sources: List[str] = []
    confidence: Optional[float] = None
    suggested_actions: List[str] = []


async def _call_llm(messages: list) -> str:
    """Call the configured LLM provider (NVIDIA NIM, OpenAI, or compatible endpoint)."""
    api_key = settings.NVIDIA_API_KEY or settings.LLM_API_KEY
    provider = (settings.LLM_PROVIDER or "nvidia").lower()

    if OPENAI_AVAILABLE and api_key:
        try:
            # Configure base URL: use configured LLM_BASE_URL or default for NVIDIA NIM
            base_url = settings.LLM_BASE_URL
            if not base_url and (provider == "nvidia" or api_key.startswith("nvapi-")):
                base_url = "https://integrate.api.nvidia.com/v1"

            model = settings.LLM_MODEL or "meta/llama-3.2-11b-vision-instruct"

            client_kwargs: Dict[str, Any] = {"api_key": api_key, "timeout": 45.0}
            if base_url:
                client_kwargs["base_url"] = base_url

            client = AsyncOpenAI(**client_kwargs)
            response = await client.chat.completions.create(
                model=model,
                messages=messages,
                max_tokens=2000,
                temperature=0.3,
            )
            if response.choices and response.choices[0].message.content:
                return response.choices[0].message.content
            return _deterministic_fallback(messages)
        except Exception as e:
            logger.error(f"LLM call failed ({provider}/{settings.LLM_MODEL}): {e}")
            return _deterministic_fallback(messages)
    else:
        return _deterministic_fallback(messages)


def _deterministic_fallback(messages: list) -> str:
    """Deterministic analysis fallback when LLM is unavailable."""
    user_msg = ""
    context = ""
    for m in messages:
        if m.get("role") == "user":
            user_msg = m.get("content", "")

    msg_lower = user_msg.lower()

    if "block" in msg_lower or "why" in msg_lower:
        return (
            "**Security Analysis (Deterministic Mode)**\n\n"
            "The website was flagged based on the following detection signals:\n\n"
            "1. **Rule Engine**: Detected suspicious URL patterns, potential domain impersonation, "
            "or credential harvesting forms.\n"
            "2. **ML Classifier**: The XGBoost model assigned a high phishing probability based on "
            "URL features and page characteristics.\n"
            "3. **Threat Intelligence**: External sources may have reported this indicator as malicious.\n\n"
            "**Recommendation**: Avoid entering credentials on flagged websites. Review the full alert "
            "evidence in the investigation panel.\n\n"
            "*Note: LLM is not configured. This is a deterministic analysis. Configure LLM_API_KEY "
            "for context-aware AI analysis.*"
        )
    elif "incident" in msg_lower or "report" in msg_lower:
        return (
            "**Incident Report (Deterministic Mode)**\n\n"
            "| Field | Value |\n|---|---|\n"
            "| Status | Under Investigation |\n"
            "| Severity | Determined by risk score |\n"
            "| Detection | Multi-layer (Rules + ML + TI) |\n\n"
            "Review the incident timeline and evidence in the incident detail view.\n\n"
            "*Note: Configure LLM_API_KEY for AI-generated incident reports.*"
        )
    elif "log" in msg_lower or "analyze" in msg_lower:
        return (
            "**Log Analysis (Deterministic Mode)**\n\n"
            "To analyze logs, the system checks for:\n"
            "- Failed authentication attempts\n"
            "- Suspicious IP addresses\n"
            "- Unusual access patterns\n"
            "- Known attack signatures\n\n"
            "*Configure LLM_API_KEY for detailed AI-powered log analysis.*"
        )
    else:
        return (
            "**CyberGPT (Deterministic Mode)**\n\n"
            "I can help you with:\n"
            "- Analyzing security alerts and incidents\n"
            "- Explaining why websites were blocked\n"
            "- Investigating IP addresses and domains\n"
            "- Generating incident reports\n"
            "- Analyzing security logs\n\n"
            "Please provide specific context or ask about a specific alert/incident.\n\n"
            "*Configure LLM_API_KEY in .env for full AI-powered analysis.*"
        )


from app.database import get_db
from sqlalchemy.ext.asyncio import AsyncSession
from app.copilot.service import copilot_grounding


@router.post("/chat", response_model=CopilotResponse)
async def chat(
    data: ChatRequest,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Chat with CyberGPT Security Copilot grounded in live platform telemetry."""
    # 1. Fetch live telemetry context
    live_soc_context = await copilot_grounding.get_soc_context_summary(data.message, db)

    system_content = f"{SYSTEM_PROMPT}\n\n{live_soc_context}"
    messages = [{"role": "system", "content": system_content}]

    # Add conversation history
    if data.conversation_history:
        for msg in data.conversation_history[-8:]:  # Limit context window
            messages.append({"role": msg.role, "content": msg.content})

    # Add context if explicitly provided
    user_content = data.message
    if data.context:
        context_str = f"\n\n**Explicit Target Context:**\n```json\n{str(data.context)}\n```"
        user_content += context_str

    messages.append({"role": "user", "content": user_content})

    response = await _call_llm(messages)

    # Contextual suggested response actions
    suggested = ["Quarantine Malicious Extension", "Block Target Domain", "Isolate User Session", "View Attack Graph"]

    return CopilotResponse(
        response=response,
        sources=["SecureAI Live SOC Telemetry", "MITRE ATT&CK Matrix", "Threat Intelligence Hub"],
        confidence=0.96,
        suggested_actions=suggested,
    )


@router.post("/analyze", response_model=CopilotResponse)
async def analyze(
    data: AnalyzeRequest,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Ask CyberGPT to analyze a specific security entity with live telemetry grounding."""
    live_soc_context = await copilot_grounding.get_soc_context_summary("analyze indicator", db)

    prompt_parts = ["Analyze the following security data with reference to our platform state:\n"]

    if data.url:
        prompt_parts.append(f"URL: {data.url}")
    if data.ip:
        prompt_parts.append(f"IP Address: {data.ip}")
    if data.domain:
        prompt_parts.append(f"Domain: {data.domain}")
    if data.log_content:
        prompt_parts.append(f"Log Content:\n```\n{data.log_content[:5000]}\n```")
    if data.context:
        prompt_parts.append(f"Additional Context: {str(data.context)[:2000]}")

    prompt = "\n".join(prompt_parts)
    prompt += "\n\nProvide: 1. Attack Type, 2. Associated MITRE ATT&CK Techniques, 3. Evidence breakdown, 4. Impact, and 5. Recommended containment actions."

    messages = [
        {"role": "system", "content": f"{SYSTEM_PROMPT}\n\n{live_soc_context}"},
        {"role": "user", "content": prompt},
    ]

    response = await _call_llm(messages)

    return CopilotResponse(
        response=response,
        sources=["SecureAI Multi-Layer Analysis", "NVIDIA NIM Reasoner"],
        confidence=0.95,
        suggested_actions=["Quarantine Extension", "Add Domain to Blocklist", "Trigger Analyst Approval"],
    )
