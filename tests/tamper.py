"""Changes to a signed or sealed value that always alter it, so a test that
expects a refusal never passes on an unchanged value."""


def flip_last_byte(signature: str) -> str:
    """The hex signature with the low bit of its last byte inverted: always
    a different value."""
    return signature[:-2] + f"{int(signature[-2:], 16) ^ 1:02x}"


def change_char(text: str, index: int) -> str:
    """The text with the character at index replaced by another one of the
    URL-safe base64 alphabet: always a different value."""
    return text[:index] + ("A" if text[index] != "A" else "B") + text[index + 1 :]
