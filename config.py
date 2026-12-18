"""Settings loaded from .env, plus fixed lists used by the checks."""

import os

from dotenv import load_dotenv

load_dotenv()

ONLINE_LOOKUPS = os.getenv("ONLINE_LOOKUPS", "true").lower() == "true"

# AI models (Stage 2). Personal-data hiding always uses local Ollama.
MODEL_PROVIDER = os.getenv("MODEL_PROVIDER", "ollama").lower()  # ollama | gemini
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen3:14b")
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini/gemini-2.5-flash")

# Official domains of commonly impersonated brands. A domain that looks like
# one of these (but is not it) is flagged as a lookalike.
KNOWN_BRANDS = [
    "paypal.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "google.com",
    "netflix.com",
    "dhl.com",
    "fedex.com",
    "linkedin.com",
    "example-bank.example",
]

URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly"}

# Reserved for documentation/testing (RFC 2606 / RFC 6761). No WHOIS/DNS lookups.
RESERVED_SUFFIXES = (".test", ".example", ".invalid", ".localhost")
RESERVED_DOMAINS = {"example.com", "example.net", "example.org"}

NEW_DOMAIN_DAYS = 30  # domains younger than this are suspicious

URGENT_PHRASES = [
    "urgent",
    "immediately",
    "within 24 hours",
    "account will be suspended",
    "account has been locked",
    "final notice",
    "act now",
    "unusual activity",
]

CREDENTIAL_PHRASES = [
    "verify your account",
    "confirm your password",
    "enter your password",
    "update your payment",
    "login to confirm",
    "log in to confirm",
    "social security number",
]

PAYMENT_PHRASES = [
    "gift card",
    "wire transfer",
    "bank details",
    "bitcoin",
    "crypto wallet",
    "western union",
]
