"""Which AI model each agent uses.

- local_model(): always Ollama on this machine. Used for personal-data hiding,
  so raw email text never leaves the computer.
- writer_model(): the MODEL_PROVIDER choice (ollama | gemini). Used for research
  and report writing, which only ever see the redacted email.
"""

from agents import ModelSettings, set_tracing_disabled
from agents.extensions.models.litellm_model import LitellmModel

import config

# The Agents SDK uploads traces to OpenAI by default. Turn that off: nothing
# about an analysed email should leave the machine except through our own calls.
set_tracing_disabled(True)

# qwen3 "thinks out loud" by default; for short tasks that only adds time.
LOCAL_SETTINGS = ModelSettings(temperature=0, extra_body={"think": False})
CLOUD_SETTINGS = ModelSettings(temperature=0.2)


def local_model() -> LitellmModel:
    return LitellmModel(model=f"ollama_chat/{config.OLLAMA_MODEL}", base_url=config.OLLAMA_BASE_URL)


def writer_model() -> tuple[LitellmModel, ModelSettings]:
    if config.MODEL_PROVIDER == "gemini":
        if not config.GEMINI_API_KEY or config.GEMINI_API_KEY.startswith("your-"):
            raise RuntimeError("MODEL_PROVIDER=gemini but GEMINI_API_KEY is not set in .env")
        return LitellmModel(model=config.GEMINI_MODEL, api_key=config.GEMINI_API_KEY), CLOUD_SETTINGS
    if config.MODEL_PROVIDER == "ollama":
        return local_model(), LOCAL_SETTINGS
    raise RuntimeError(f"Unknown MODEL_PROVIDER '{config.MODEL_PROVIDER}' (use ollama or gemini)")
