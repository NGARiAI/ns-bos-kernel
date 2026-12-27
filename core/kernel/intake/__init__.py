"""Content intake: files rebuilt as plain text in the sandbox, with known
ways of hiding text found and removed (docs/CONTENT_INTAKE.md).

The modules chars, text, limits and worker use the standard
library only and import nothing outside this package: they run inside
bubblewrap, where this directory is the only kernel code bound
(BwrapSandbox.run_module). parent runs them there and checks what comes
back.
"""
