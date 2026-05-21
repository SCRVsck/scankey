"""AI API key regex patterns for detection."""

import re
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class KeyPattern:
    """A regex pattern for detecting a specific type of AI API key."""

    name: str
    provider: str
    regex: str
    description: str = ""
    severity: str = "high"
    example: str = ""


# fmt: off
PATTERNS: List[KeyPattern] = [
    # ── OpenAI ──
    KeyPattern(
        name="openai_project_key",
        provider="OpenAI",
        regex=r"sk-proj-[A-Za-z0-9_\-]{32,}",
        description="OpenAI project-scoped API key",
        example="sk-proj-abc123def456...",
    ),
    KeyPattern(
        name="openai_service_key",
        provider="OpenAI",
        regex=r"sk-svcacct-[A-Za-z0-9_\-]{32,}",
        description="OpenAI service account key",
        example="sk-svcacct-abc123def456...",
    ),
    KeyPattern(
        name="openai_standard_key",
        provider="OpenAI",
        regex=r"sk-[A-Za-z0-9_\-]{20,}",
        description="OpenAI standard API key",
        example="sk-abc123def456...",
    ),
    KeyPattern(
        name="openai_admin_key",
        provider="OpenAI",
        regex=r"sk-admin-[A-Za-z0-9_\-]{32,}",
        description="OpenAI admin key",
        example="sk-admin-abc123def456...",
    ),

    # ── Anthropic ──
    KeyPattern(
        name="anthropic_api_key",
        provider="Anthropic",
        regex=r"sk-ant-api03-[A-Za-z0-9_\-]{40,}",
        description="Anthropic (Claude) API key",
        example="sk-ant-api03-abc123...xyz",
    ),
    KeyPattern(
        name="anthropic_admin_key",
        provider="Anthropic",
        regex=r"sk-ant-admin-[A-Za-z0-9_\-]{40,}",
        description="Anthropic admin key",
        example="sk-ant-admin-abc123...xyz",
    ),

    # ── Google AI / Gemini ──
    KeyPattern(
        name="google_ai_key",
        provider="Google AI",
        regex=r"AIza[0-9A-Za-z\-_]{35}",
        description="Google AI / Gemini API key",
        example="AIzaSyABC123...xyz",
    ),
    KeyPattern(
        name="google_cloud_api_key",
        provider="Google Cloud",
        regex=r"ya29\.[0-9A-Za-z\-_]{100,}",
        description="Google Cloud OAuth access token",
        severity="medium",
    ),
    KeyPattern(
        name="google_service_account",
        provider="Google Cloud",
        regex=r"\"type\"\s*:\s*\"service_account\"",
        description="Google Cloud service account JSON key",
        severity="critical",
    ),

    # ── DeepSeek ──
    KeyPattern(
        name="deepseek_api_key",
        provider="DeepSeek",
        regex=r"sk-[A-Za-z0-9]{32}",
        description="DeepSeek API key",
        example="sk-abc123...xyz",
    ),

    # ── Cohere ──
    KeyPattern(
        name="cohere_api_key",
        provider="Cohere",
        regex=r"\b[A-Za-z0-9]{40}\b",
        description="Cohere API key (40-char — heuristic, word-bounded)",
        severity="medium",
    ),
    KeyPattern(
        name="cohere_trial_key",
        provider="Cohere",
        regex=r"(?:COHERE_API_KEY|cohere_api_key)\s*[:=]\s*[\"']?([A-Za-z0-9]{40})[\"']?",
        description="Cohere API key in config context",
        severity="high",
    ),

    # ── HuggingFace ──
    KeyPattern(
        name="huggingface_api_key",
        provider="HuggingFace",
        regex=r"hf_[A-Za-z0-9]{34}",
        description="HuggingFace API key",
        example="hf_abc123...xyz",
    ),
    KeyPattern(
        name="huggingface_org_key",
        provider="HuggingFace",
        regex=r"hf_org_[A-Za-z0-9]{34}",
        description="HuggingFace organization key",
    ),

    # ── Replicate ──
    KeyPattern(
        name="replicate_api_key",
        provider="Replicate",
        regex=r"r8_[A-Za-z0-9]{30,}",
        description="Replicate API key",
        example="r8_abc123...xyz",
    ),

    # ── Together AI ──
    KeyPattern(
        name="together_api_key",
        provider="Together AI",
        regex=r"\b[0-9a-f]{32,64}\b",
        description="Together AI key (hex heuristic — word-bounded)",
        severity="low",
    ),
    KeyPattern(
        name="together_config_key",
        provider="Together AI",
        regex=r"(?:TOGETHER_API_KEY|together_api_key)\s*[:=]\s*[\"']?([A-Za-z0-9]{32,64})[\"']?",
        description="Together AI key in config context",
        severity="high",
    ),

    # ── Mistral AI ──
    KeyPattern(
        name="mistral_api_key",
        provider="Mistral AI",
        regex=r"\b[A-Za-z0-9]{32}\b",
        description="Mistral API key (32-char — heuristic, word-bounded)",
        severity="low",
    ),
    KeyPattern(
        name="mistral_config_key",
        provider="Mistral AI",
        regex=r"(?:MISTRAL_API_KEY|mistral_api_key)\s*[:=]\s*[\"']?([A-Za-z0-9]{32})[\"']?",
        description="Mistral key in config context",
        severity="high",
    ),

    # ── Azure OpenAI ──
    KeyPattern(
        name="azure_openai_key",
        provider="Azure OpenAI",
        regex=r"\b[A-Za-z0-9]{32}\b",
        description="Azure OpenAI key (32-char — heuristic, word-bounded)",
        severity="low",
    ),
    KeyPattern(
        name="azure_openai_config",
        provider="Azure OpenAI",
        regex=r"AZURE_OPENAI_API_KEY\s*[:=]\s*[\"']?([A-Za-z0-9]{32})[\"']?",
        description="Azure OpenAI key in config context",
        severity="high",
    ),
    KeyPattern(
        name="azure_openai_endpoint_key",
        provider="Azure OpenAI",
        regex=r"https://[a-zA-Z0-9\-]+\.openai\.azure\.com/",
        description="Azure OpenAI endpoint URL (indicates key nearby)",
        severity="medium",
    ),

    # ── Groq ──
    KeyPattern(
        name="groq_api_key",
        provider="Groq",
        regex=r"gsk_[A-Za-z0-9]{40,}",
        description="Groq API key",
        example="gsk_abc123...xyz",
    ),

    # ── Perplexity ──
    KeyPattern(
        name="perplexity_api_key",
        provider="Perplexity",
        regex=r"pplx-[A-Za-z0-9]{40,}",
        description="Perplexity API key",
        example="pplx-abc123...xyz",
    ),

    # ── AI21 Labs ──
    KeyPattern(
        name="ai21_api_key",
        provider="AI21 Labs",
        regex=r"\b[A-Za-z0-9]{32}\b",
        description="AI21 API key (32-char — heuristic, word-bounded)",
        severity="low",
    ),
    KeyPattern(
        name="ai21_config_key",
        provider="AI21 Labs",
        regex=r"(?:AI21_API_KEY|ai21_api_key)\s*[:=]\s*[\"']?([A-Za-z0-9]{32})[\"']?",
        description="AI21 key in config context",
        severity="high",
    ),

    # ── Stability AI ──
    KeyPattern(
        name="stability_api_key",
        provider="Stability AI",
        regex=r"sk-[A-Za-z0-9]{40,}",
        description="Stability AI API key",
        example="sk-abc123...xyz",
    ),

    # ── AWS Bedrock (access key pattern) ──
    KeyPattern(
        name="aws_access_key",
        provider="AWS",
        regex=r"AKIA[0-9A-Z]{16}",
        description="AWS access key ID (used for Bedrock)",
        severity="high",
    ),
    KeyPattern(
        name="aws_secret_key_context",
        provider="AWS",
        regex=r"(?:AWS_SECRET_ACCESS_KEY|aws_secret_access_key)\s*[:=]\s*[\"']?([A-Za-z0-9/+]{40})[\"']?",
        description="AWS secret key in config context",
        severity="critical",
    ),

    # ── Generic config-file API keys ──
    KeyPattern(
        name="generic_api_key_env",
        provider="Generic",
        regex=r"(?:API_KEY|api_key|apikey|APIKEY)\s*[:=]\s*[\"']?(sk-[A-Za-z0-9_\-]{20,})[\"']?",
        description="Generic API key in env/config context",
        severity="high",
    ),
    KeyPattern(
        name="generic_bearer_token",
        provider="Generic",
        regex=r"Authorization\s*:\s*Bearer\s+([A-Za-z0-9_\-\.]{20,})",
        description="Bearer token in Authorization header",
        severity="high",
    ),

    # ── Claude Code / Anthropic session tokens ──
    KeyPattern(
        name="claude_session_key",
        provider="Anthropic",
        regex=r"sk-ant-[A-Za-z0-9_\-]{30,}",
        description="Anthropic/Claude session or API key variant",
    ),

    # ── Jina AI ──
    KeyPattern(
        name="jina_api_key",
        provider="Jina AI",
        regex=r"jina_[A-Za-z0-9]{32,}",
        description="Jina AI API key",
        example="jina_abc123...xyz",
    ),

    # ── Voyage AI ──
    KeyPattern(
        name="voyage_api_key",
        provider="Voyage AI",
        regex=r"vo-[A-Za-z0-9]{20,}",
        description="Voyage AI embedding API key",
        example="vo-abc123...xyz",
    ),

    # ── Fireworks AI ──
    KeyPattern(
        name="fireworks_api_key",
        provider="Fireworks AI",
        regex=r"fw_[A-Za-z0-9]{32,}",
        description="Fireworks AI API key",
        example="fw_abc123...xyz",
    ),

    # ── Anyscale ──
    KeyPattern(
        name="anyscale_api_key",
        provider="Anyscale",
        regex=r"esecret_[A-Za-z0-9]{32,}",
        description="Anyscale API key",
        example="esecret_abc123...xyz",
    ),

    # ── OpenAI-compatible endpoints (generic bearer) ──
    KeyPattern(
        name="openai_compat_key",
        provider="OpenAI-Compatible",
        regex=r"(?:OPENAI_API_BASE|openai_api_base)\s*[:=]\s*[\"']?(https?://[^\s\"']+)[\"']?",
        description="OpenAI-compatible base URL (custom endpoint)",
        severity="medium",
    ),

    # ── 百度千帆 / 文心一言 ──
    KeyPattern(
        name="baidu_qianfan_key",
        provider="Baidu Qianfan",
        regex=r"(?:QIANFAN_AK|qianfan_ak|BAIDU_API_KEY)\s*[:=]\s*[\"']?([A-Za-z0-9]{16,})[\"']?",
        description="Baidu Qianfan / Wenxin API key",
        severity="high",
    ),

    # ── 讯飞星火 ──
    KeyPattern(
        name="iflytek_spark_key",
        provider="iFlytek Spark",
        regex=r"(?:SPARK_APP_ID|SPARK_API_KEY|spark_api_key)\s*[:=]\s*[\"']?([A-Za-z0-9]{16,})[\"']?",
        description="iFlytek Spark API credentials",
        severity="high",
    ),

    # ── 阿里云通义千问 ──
    KeyPattern(
        name="aliyun_tongyi_key",
        provider="Alibaba Tongyi",
        regex=r"sk-[A-Za-z0-9]{24,36}",
        description="Alibaba Tongyi Qianwen (DashScope) API key",
        severity="high",
    ),
    KeyPattern(
        name="dashscope_config_key",
        provider="Alibaba Tongyi",
        regex=r"(?:DASHSCOPE_API_KEY|dashscope_api_key)\s*[:=]\s*[\"']?(sk-[A-Za-z0-9]{24,})[\"']?",
        description="DashScope key in config context",
        severity="high",
    ),

    # ── 智谱AI / GLM ──
    KeyPattern(
        name="zhipu_api_key",
        provider="Zhipu AI",
        regex=r"[A-Za-z0-9]{32}\.[A-Za-z0-9]{16}",
        description="Zhipu AI / ChatGLM API key",
        severity="high",
    ),
    KeyPattern(
        name="zhipu_config_key",
        provider="Zhipu AI",
        regex=r"(?:ZHIPU_API_KEY|zhipu_api_key)\s*[:=]\s*[\"']?([A-Za-z0-9]{32}\.[A-Za-z0-9]{16})[\"']?",
        description="Zhipu AI key in config context",
        severity="high",
    ),

    # ── Moonshot / Kimi ──
    KeyPattern(
        name="moonshot_api_key",
        provider="Moonshot AI",
        regex=r"sk-[A-Za-z0-9]{32,64}",
        description="Moonshot / Kimi API key",
        severity="high",
    ),
    KeyPattern(
        name="moonshot_config_key",
        provider="Moonshot AI",
        regex=r"(?:MOONSHOT_API_KEY|moonshot_api_key)\s*[:=]\s*[\"']?(sk-[A-Za-z0-9]{32,})[\"']?",
        description="Moonshot key in config context",
        severity="high",
    ),

    # ── 零一万物 / Yi ──
    KeyPattern(
        name="lingyi_api_key",
        provider="01.AI (Yi)",
        regex=r"sk-[A-Za-z0-9]{32,64}",
        description="01.AI / Yi API key",
        severity="high",
    ),
    KeyPattern(
        name="lingyi_config_key",
        provider="01.AI (Yi)",
        regex=r"(?:YI_API_KEY|yi_api_key)\s*[:=]\s*[\"']?(sk-[A-Za-z0-9]{32,})[\"']?",
        description="01.AI Yi key in config context",
        severity="high",
    ),
]
# fmt: on


def compile_patterns(
    patterns: Optional[List[KeyPattern]] = None,
) -> List[tuple]:
    """Return list of (KeyPattern, compiled_regex)."""
    src = patterns if patterns is not None else PATTERNS
    return [(p, re.compile(p.regex)) for p in src]


# High-confidence patterns that are unlikely to false-positive
HIGH_CONFIDENCE_PREFIXES = frozenset({
    "sk-proj-", "sk-svcacct-", "sk-admin-", "sk-ant-api03-", "sk-ant-admin-",
    "hf_", "hf_org_", "r8_", "gsk_", "pplx-", "jina_", "vo-", "fw_",
    "esecret_", "AIza",
})
