"""The limits of one intake, and the words a refusal gives."""

MAX_INPUT = 32 << 20  # bytes of the file
MAX_CLEAN = 4 << 20  # bytes of the clean text, in UTF-8
MAX_JSON_DEPTH = 64  # arrays and objects inside each other
MAX_HTML_DEPTH = 256  # elements open inside each other
MAX_CSV_FIELD = 1 << 20  # characters of one CSV field
MAX_INT_DIGITS = 4300  # digits of one JSON number

# A refusal: the file is not delivered and no clean copy is made.
UNSUPPORTED = "unsupported"  # not a format or encoding intake reads
TOO_LARGE = "too_large"  # over MAX_INPUT, or a clean copy over MAX_CLEAN
PARSE_FAILED = "parse_failed"  # the parser refused the file
REFUSALS = (UNSUPPORTED, TOO_LARGE, PARSE_FAILED)


class Refused(Exception):
    """Intake refuses the file. reason is one of REFUSALS."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason
