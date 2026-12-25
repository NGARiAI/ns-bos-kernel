"""The inference demo: `python -m core.kernel.inference`. It lists the engines
found on loopback and, when Ollama is running, asks it one question."""

import logging

from . import InferenceEngine, InferenceEngineManager

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    manager = InferenceEngineManager()

    status = manager.get_status()
    print(f"Available engines: {status['available_engines']}")
    print(f"Registered models: {status['registered_models']}")

    if InferenceEngine.OLLAMA in manager.engines:
        print("\nOllama is available - testing generation...")
        try:
            response = manager.generate(
                "qwen3:32b", "What is the NS-BOS kernel?", engine=InferenceEngine.OLLAMA
            )
            print(f"Response: {response[:200]}...")
        except Exception as e:  # noqa: BLE001 - CLI smoke test
            print(f"Generation test failed: {e}")
