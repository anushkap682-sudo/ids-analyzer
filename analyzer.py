from groq import Groq
import os
import re

client = Groq(api_key=os.environ["GROQ_API_KEY"])

DEPTH_GUIDE = {
    "quick":    "Provide a brief summary of the most critical threats only.",
    "standard": "Provide a detailed analysis of all threats, patterns, and recommendations.",
    "deep":     "Provide an exhaustive forensic analysis with full attack timelines, TTPs, and remediation steps.",
}

PROMPT_TEMPLATE = """You are an expert cybersecurity analyst specializing in intrusion detection.

Log source type: {log_type}
Analysis depth: {depth_guide}

Analyze the following logs and provide:
1. **Overall Severity** (Critical / High / Medium / Low)
2. **Threats Detected** — list each threat found
3. **Attack Patterns** — describe any patterns or sequences
4. **Affected Assets** — IPs, users, services involved
5. **Recommendations** — concrete remediation steps

Logs:
{logs}
"""

def analyze(logs: str, log_type: str = "auto", depth: str = "standard") -> str:
    prompt = PROMPT_TEMPLATE.format(log_type=log_type, depth_guide=DEPTH_GUIDE[depth], logs=logs)
    response = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": prompt}]
    )
    return response.choices[0].message.content

def parse_severity(result: str) -> str:
    for level in ["Critical", "High", "Medium", "Low"]:
        if re.search(level, result, re.IGNORECASE):
            return level
    return "Unknown"