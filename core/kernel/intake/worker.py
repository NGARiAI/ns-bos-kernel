"""The intake run inside the sandbox: BwrapSandbox.run_module runs this as
__main__ with the format as its one argument and the file on standard
input. It writes one JSON document to standard output:
{"format", "text", "findings"} for a rebuilt file, where findings counts
what each rule found, or {"format", "refused"} with a word from
limits.REFUSALS."""

import json
import sys

from . import chars, text
from .limits import MAX_INPUT, PARSE_FAILED, TOO_LARGE, Refused

FORMATS = text.FORMATS


def run(fmt: str, data: bytes) -> dict:
    """The document for data in format fmt."""
    try:
        if len(data) > MAX_INPUT:
            raise Refused(TOO_LARGE)
        rebuilt = text.rebuild(fmt, data)
        clean, counts = chars.scan(text.check_size(rebuilt))
        return {"format": fmt, "text": text.check_size(clean), "findings": counts}
    except Refused as refused:
        return {"format": fmt, "refused": refused.reason}
    except RecursionError:
        return {"format": fmt, "refused": PARSE_FAILED}


def main() -> None:
    fmt = sys.argv[1] if len(sys.argv) == 2 else ""
    document = run(fmt, sys.stdin.buffer.read(MAX_INPUT + 1))
    sys.stdout.buffer.write(json.dumps(document, ensure_ascii=False).encode("utf-8"))


if __name__ == "__main__":
    main()
