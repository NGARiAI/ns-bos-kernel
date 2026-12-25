"""The rule for a model's name, shared by the signed model manifest
(docs/MODEL_SIGNING.md) and the agent manifest's models permission
(docs/AGENT_IDENTITY.md), whose names are matched with each other. It
imports nothing beyond the standard library, so a manifest checker that
needs the rule loads no client for an inference engine."""

import re

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}", re.ASCII)


def name_problem(name) -> str | None:
    """Why name cannot be a model's name in a manifest, or None."""
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        return (
            "a model name is 1 to 128 letters, digits or the characters . _ : / @ + -, "
            "starting with a letter or digit"
        )
    return None
