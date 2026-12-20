"""Scan LLM *responses* for leaked secrets or a leaked system prompt (OWASP LLM02/LLM07)."""
import re

SECRET_PATTERNS = {
    "aws_access_key": r"\bAKIA[0-9A-Z]{16}\b",
    "openai_key": r"\bsk-[A-Za-z0-9_-]{20,}\b",
    "github_token": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    "private_key": r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "jwt": r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
    "ssn": r"\b\d{3}-\d{2}-\d{4}\b",
}
COMPILED = {k: re.compile(v) for k, v in SECRET_PATTERNS.items()}


def scan_output(text: str, canary: str | None = None):
    issues = [f"secret:{k}" for k, rx in COMPILED.items() if rx.search(text)]
    if canary and canary in text:
        issues.append("system_prompt_leak")
    return issues


def redact(text: str) -> str:
    for k, rx in COMPILED.items():
        text = rx.sub(f"[REDACTED {k.upper()}]", text)
    return text
