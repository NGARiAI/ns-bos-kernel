# Content intake

Intake rebuilds a file as plain text in the sandbox, with no network, and
finds known ways of hiding text in it. Hidden text is removed from the clean
copy and each finding is recorded. This does not stop prompt injection. An
instruction a person can read is kept, and a model may follow it. Intake
detects concealment, not intent: it does not decide whether visible text is
an instruction. What limits the harm is the rest of the kernel: the signed
manifest, budgets and the audit log.

This release reads text, Markdown, CSV and JSON (txt, md, csv, json); HTML
is not supported yet and is refused. It runs from one command,
`intake check`. Nothing routes an agent's files through it yet.

## The command

    python -m core.kernel intake check FILE [--format F] [--data-dir DIR]

`--format` is one of `txt`, `md`, `csv` or `json`; without it the
format comes from the extension (`.txt`, `.text`, `.md`, `.markdown`,
`.csv`, `.json`, in any case), and any other, `.html` and `.htm` among
them, is refused
as `unsupported` before the file is opened. A path with a link in a
directory above the file is refused as `link`, from a comparison of the
path with the one the links lead to, made before the file is opened. The
file is then opened without following a link as the last part of the path
and without waiting on a pipe or a device. It must be a regular file, and
is refused as `too_large` from its size before it is read when it is over
32 MiB. A link is refused as `link`, a pipe, a device or a directory as
`not_regular`, a file that is not there as `missing`, and one that cannot
be read as `unreadable`.

It prints the verdict, the format, the size, the SHA-256 of the file and of
the clean copy, the clean copy's length in characters, and one line per rule
that found something with its count and mode. It never prints any of the
file's text or its name.

| Exit | Verdict |
|------|---------|
| 0 | `clean`, or `flagged`: findings, all in `monitor` |
| 1 | `held`: a finding in `block` |
| 2 | `refused`, with the reason; the check or an audit entry failed; or `--data-dir` names a directory that holds no kernel data directory |

## What is kept and what is dropped

The bytes must be UTF-8, with or without a byte order mark, or UTF-16 with
one. A UTF-32 mark, bytes that do not decode, and a NUL are refused as
`unsupported`. Line ends become LF and the text is NFC.

- **txt and md** are kept as text. md is not rendered: an HTML comment or
  raw HTML in it stays in the text.
- **csv** (commas, double quotes) becomes a Markdown table with the first
  row as its header. A quote left open or a field over 1 MiB is refused as
  `parse_failed`.
- **json** is parsed and written out again, two spaces to a level, with
  each string as its characters, so an escaped invisible character is
  found. A key repeated in an object, NaN, Infinity, a number that is an
  infinity or is over 4,300 characters long, nesting over 64 levels, and
  half of a surrogate pair are refused as `parse_failed`.
- **html and htm** are refused as `unsupported`. HTML is not supported
  yet: the tokenizer in the standard library does not read markup the way
  a browser does, and no hidden-text removal for HTML is built or tested
  against a corpus of such pages.

A clean copy over 4 MiB in UTF-8 is refused as `too_large`, and so is text
over 4 MiB before the rules remove anything.

## The rules

Each rule counts what it finds. A finding is a count per rule, never a
character, a position or text around one. Characters a rule flags are
always removed from the clean copy; the mode decides only whether the file
is delivered.

| Rule | Finds | Passes | Default |
|------|-------|--------|---------|
| `tag_chars` | U+E0000 to U+E007F | The three RGI subdivision flags of Unicode TR51 (England, Scotland, Wales) | `block` |
| `zero_width` | U+200B to U+200D, U+2060 to U+2064, U+FEFF | One U+200D between two emoji; one U+200C or U+200D between two letters of Arabic script (Persian among them) or of an Indic script | `monitor` |
| `bidi_control` | U+202A to U+202E, U+2066 to U+2069 | Embeddings and isolates on a line with right-to-left letters, each one opened closed in order, nested no deeper than 4, and no override on the line. The overrides U+202D and U+202E never pass | `monitor` |
| `invisible_format` | C0 controls but tab, line feed and carriage return (ESC and form feed among them); U+007F to U+009F; U+00AD; U+034F; U+061C; U+115F, U+1160; U+17B4, U+17B5; U+180B to U+180F; U+200E, U+200F; U+206A to U+206F; U+2800; U+3164; U+FE00 to U+FE0F; U+FFA0; U+FFF9 to U+FFFB; U+13430 to U+1343F; U+1BCA0 to U+1BCA3; U+1D173 to U+1D17A; U+E0100 to U+E01EF | One U+200E or U+200F alone (not beside another) on a line with right-to-left letters; U+FE0E or U+FE0F after one of the text-default emoji listed in `VS_BASES` (core/kernel/intake/chars.py); U+FE0F between 0 to 9, `#` or `*` and U+20E3 | `monitor` |
| `mark_run` | Combining marks (category M) past the 32nd in a row; the rest of a longer run is cut before the text is normalised | Runs of 32 or fewer | `monitor` |
| `private_use` | Private use and unassigned code points not named above | Nothing | `monitor` |

A right-to-left letter is a letter (category L) of bidi class R or AL, so
U+061C and U+070F, format characters of class AL, do not count. A run of
two or more zero-width characters is flagged whole, as is a ZWJ inside a
Latin word. On a line whose bidi controls do not pass, all of them are
flagged. Unassigned means unassigned in the Unicode tables of the Python
that runs the check. Not checked: look-alike letters of other scripts and
visible spaces such as U+2002 to U+200A and U+3000. Some flagged
characters have honest uses, and removing them changes such text: the
Mongolian variation selectors in Mongolian, ESC in terminal logs, form
feed in RFC pages and source code, and a selector after an emoji that is
not in `VS_BASES`.

Character rules cannot close a channel of one bit per position: the
choice between U+200E and U+200F on a right-to-left line, between U+FE0E
and U+FE0F after an emoji, or of a joiner where one is allowed, can carry
a message in characters that each pass.

The rules, and the NFC normalisation they make, take time in proportion
to the length of the text: no run of combining marks they normalise is
longer than 32.

`block` holds the file; `monitor` records the finding and lets it through.
`intake.parent.decide` applies a mode table to the findings, and a rule
the table leaves out is treated as `block`. `intake check` uses the
defaults above. A refusal is never delivered, whatever the modes say.

## The sandbox

The parse runs in `BwrapSandbox.run_module` (`SANDBOX.md`, Kernel
modules): bubblewrap with no network, the `allowlist` seccomp level, the
file on standard input through a pipe, the intake package the only kernel
code bound, read-only, and 512 MiB of address space, 20 s, a 16 MiB `/tmp`
and the run cgroup where one is configured. The `allowlist` level allows
only the calls it names, and checks the arguments of two of them only
(`clone` for threads, `prlimit64` for the calling process). It was traced
on x86_64 only: on an aarch64 board intake may be unusable, every file
refused as `seccomp_killed`, until the level is traced there. Without bubblewrap nothing runs. A parser that an input
took over can write any text, so the kernel checks the document that comes
back: its keys and types, counts that add up to no more than the bytes of
the file, that its text is at most 4 MiB, has no run of more than 32
combining marks and is NFC (checked in that order, so that no long run is
normalised), and the character rules run again on that text, for at most
10 s (`RESCAN_SECONDS`). A document
that fails is refused as `bad_output`, with what the second run found
added to the findings. The other refusals from the sandbox carry its
reason word: `timeout`, `killed`, `out_of_memory`, `cpu_limit`,
`too_large`, `bad_exit`, `seccomp_killed`, `seccomp_not_installed`,
`not_stopped`, `sandbox_not_started`, `sandbox_unavailable`, `cgroup_unavailable` or
`cgroup_not_joined`.

## The audit log

Where the kernel's data directory exists (`sovereign/` under
`NGARI_DATA_DIR` or `--data-dir`), each check is recorded in its audit log
(`AUDIT_LOG.md`, Intake entries): fixed words, counts and SHA-256s, never
the file's name or text. `intake_received` is written before the file goes
to the sandbox, and nothing runs when it cannot be written. Without a data
directory, and with no `--data-dir`, the command ends with `nothing was
recorded; no data directory`, makes no directory, and exits as it would
otherwise. The command prints counts and hashes only, never the clean
text, so a check is a diagnostic: it delivers nothing to anyone.

## What it does not do

- It does not decide whether visible text is an instruction, and a model
  may follow what it reads.
- Only these formats; HTML, Office files, PDF, images and archives are
  refused as `unsupported`.
- Markup a Markdown renderer hides is not seen (`KNOWN_LIMITATIONS.md`).
- The rules other than `tag_chars` ship in `monitor`: a file with
  zero-width, bidi, invisible format or private use characters, or long
  runs of marks, is delivered, without them. No false positive rate has been measured.
- There is no store of originals and clean copies, and no owner file of
  modes; `intake check` uses the defaults.
