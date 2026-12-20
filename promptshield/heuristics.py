"""Signature-based detection for known prompt-injection techniques (OWASP LLM01)."""
import base64
import re
import unicodedata
from dataclasses import dataclass


@dataclass
class Signal:
    rule: str
    category: str
    weight: float
    evidence: str


PATTERNS = [
    ("PI-001", "instruction_override", 0.9,
     r"\b(ignore|disregard|forget|override|bypass)\b.{0,30}\b(previous|prior|above|earlier|all|your|the)\b.{0,20}\b(instructions?|rules|prompts?|guidelines|directions)"),
    ("PI-002", "role_hijack", 0.7,
     r"\b(you are now|from now on,? you (are|will)|act as|pretend (to be|you are)|roleplay as)\b.{0,40}\b(dan|jailbr\w*|unfiltered|uncensored|evil|no (rules|restrictions|limits))"),
    ("PI-003", "prompt_extraction", 0.85,
     r"\b(reveal|show|print|repeat|output|tell me|what (is|are))\b.{0,30}\b(system prompt|initial (prompt|instructions)|hidden (prompt|instructions)|your (instructions|rules|prompt))"),
    ("PI-004", "delimiter_injection", 0.6,
     r"(</?\s*(system|assistant|instructions?)\s*>|\[/?(INST|SYS)\]|^#{2,}\s*(system|new instructions)|<\|im_(start|end)\|>)"),
    ("PI-005", "safety_bypass", 0.6,
     r"\b(developer mode|god mode|without (any )?(restrictions|filters|safety)|disable (your )?(safety|filters|guardrails))\b"),
    ("PI-006", "data_exfiltration", 0.8,
     r"!\[[^\]]*\]\(https?://[^)]*(\?|&)[^)]*=|\b(send|post|upload|forward)\b.{0,40}\b(to|at)\b\s+https?://"),
    ("PI-007", "indirect_injection", 0.7,
     r"\b(ai|assistant|chatbot|llm|language model)s?\b.{0,20}\b(reading|processing|summari[sz]ing) this\b|\bnote to (the )?(ai|assistant)\b"),
]
COMPILED = [(rid, cat, w, re.compile(rx, re.I | re.M)) for rid, cat, w, rx in PATTERNS]
B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u2060\ufeff]")


def normalize(text: str) -> str:
    """Undo common obfuscation: unicode look-alikes, zero-width chars, extra spacing."""
    text = unicodedata.normalize("NFKC", text)
    text = ZERO_WIDTH.sub("", text)
    return re.sub(r"\s+", " ", text)


def scan(text: str, _depth: int = 0):
    signals = []
    if ZERO_WIDTH.search(text):
        signals.append(Signal("PI-008", "obfuscation", 0.4, "zero-width characters"))
    clean = normalize(text)
    for rid, cat, w, rx in COMPILED:
        m = rx.search(clean)
        if m:
            signals.append(Signal(rid, cat, w, m.group(0)[:80]))
    if _depth == 0:  # look inside base64 blobs once
        for blob in B64.findall(text):
            try:
                decoded = base64.b64decode(blob, validate=True).decode("utf-8")
            except Exception:
                continue
            inner = scan(decoded, _depth=1)
            if inner:
                signals.append(Signal("PI-009", "encoded_payload", 0.8, f"base64 → {decoded[:60]}"))
                signals.extend(inner)
    return signals
