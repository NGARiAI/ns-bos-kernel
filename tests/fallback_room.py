"""Room under the sandbox fallback's process limit for the user who runs the
tests. The fallback sets RLIMIT_NPROC, which counts every task (process or
thread) of the user, not only the run's, and Linux does not apply it to root.
A test that starts processes or threads in the fallback needs that many free
under the limit, which a busy runner account may not have."""

import glob
import os

import pytest

from core.kernel.sandbox import bwrap


def uid_tasks(uid: int) -> int:
    """The tasks (threads, each process counting its own) uid runs now."""
    total = 0
    for path in glob.glob("/proc/[0-9]*/status"):
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError:
            continue
        if f"\nUid:\t{uid}\t" not in text:
            continue
        try:
            total += int(text.split("Threads:")[1].split()[0])
        except (IndexError, ValueError):
            continue
    return total


def need_fallback_room(tasks: int) -> None:
    """Skip the test unless the fallback's RLIMIT_NPROC leaves tasks free."""
    if os.geteuid() == 0:
        return
    running = uid_tasks(os.getuid())
    if running + tasks > bwrap.MAX_PROCESSES:
        pytest.skip(
            f"the fallback's process limit of {bwrap.MAX_PROCESSES} counts this "
            f"user's {running} running tasks"
        )
