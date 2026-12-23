"""BwrapSandbox.run_module (docs/SANDBOX.md, Kernel modules): kernel code
run on untrusted input in bubblewrap under the strict filter, with the
input on a pipe, one JSON document out, fixed reasons for every failure
and no run without bubblewrap. The runs use real bubblewrap; they are
skipped where it cannot run, unless NGARI_REQUIRE_BWRAP=1."""

import logging
import os
import signal
import textwrap

import pytest

from core.kernel.sandbox import bwrap

SECRET = "quarterly figures for the board 7Q2X"


@pytest.fixture(autouse=True)
def _no_cgroup(monkeypatch):
    monkeypatch.delenv("NGARI_SANDBOX_CGROUP", raising=False)


@pytest.fixture
def sandbox():
    if not bwrap.probe_bwrap()["ok"]:
        if os.environ.get("NGARI_REQUIRE_BWRAP") == "1":
            pytest.fail("bubblewrap cannot run here and NGARI_REQUIRE_BWRAP=1")
        pytest.skip("bubblewrap cannot run here")
    return bwrap.BwrapSandbox(require_bwrap=True)


@pytest.fixture
def package(tmp_path):
    """A package of test modules, made by write(name, source)."""
    root = tmp_path / "fakeparse"
    root.mkdir()
    (root / "__init__.py").write_text("")

    def write(name: str, source: str) -> str:
        (root / f"{name}.py").write_text(textwrap.dedent(source))
        return f"fakeparse.{name}"

    write.path = str(root)
    return write


def _run(sandbox, package, name, source, data=b"", **kwargs):
    module = package(name, source)
    return sandbox.run_module(module, data, package=package.path, **kwargs)


ECHO = """
import hashlib, json, sys
data = sys.stdin.buffer.read()
print(json.dumps({"n": len(data), "sha": hashlib.sha256(data).hexdigest(),
                  "argv": sys.argv[1:]}))
"""


def test_the_input_arrives_on_standard_input_and_the_document_comes_back(
    sandbox, package
):
    import hashlib

    data = os.urandom(3 << 20)  # larger than a pipe holds
    result = _run(sandbox, package, "echo", ECHO, data, args=("txt", "a_1"))
    assert result.ok and result.reason == ""
    assert result.output == {
        "n": len(data),
        "sha": hashlib.sha256(data).hexdigest(),
        "argv": ["txt", "a_1"],
    }


def test_a_module_that_reads_nothing_still_runs(sandbox, package):
    result = _run(sandbox, package, "quiet", "print('[]')\n", b"x" * (1 << 20))
    assert result.ok and result.output == []


def test_an_empty_input_closes_standard_input(sandbox, package):
    result = _run(sandbox, package, "echo", ECHO, b"")
    assert result.ok and result.output["n"] == 0


def test_the_run_sees_a_pipe_and_no_host_path(sandbox, package, tmp_path):
    original = tmp_path / "original.txt"
    original.write_text(SECRET)
    result = _run(
        sandbox, package, "where",
        f"""
        import json, os, stat
        seccomp = [l.split()[1] for l in open('/proc/self/status') if l.startswith('Seccomp:')]
        print(json.dumps({{
            "stdin_fifo": stat.S_ISFIFO(os.fstat(0).st_mode),
            "original": os.path.exists({str(original)!r}),
            "tmp_path": os.path.exists({str(tmp_path)!r}),
            "kernel": os.path.exists('/opt/ns-bos-kernel'),
            "package": sorted(os.listdir('/ngari')),
            "seccomp": seccomp,
            "uid": os.getuid(),
        }}))
        """,
        original.read_bytes(),
    )  # fmt: skip
    assert result.ok, result.reason
    assert result.output == {
        "stdin_fifo": True,
        "original": False,
        "tmp_path": False,
        "kernel": False,
        "package": ["fakeparse"],
        "seccomp": ["2"],  # a filter is in place
        "uid": 65534,
    }


def test_the_package_is_read_only_and_the_sandbox_binds_are_not_given(
    tmp_path, package
):
    if not bwrap.probe_bwrap()["ok"]:
        if os.environ.get("NGARI_REQUIRE_BWRAP") == "1":
            pytest.fail("bubblewrap cannot run here and NGARI_REQUIRE_BWRAP=1")
        pytest.skip("bubblewrap cannot run here")
    shared = tmp_path / "shared"
    shared.mkdir()
    sandbox = bwrap.BwrapSandbox(
        require_bwrap=True, extra_ro_binds=[(str(shared), "/data")]
    )
    result = _run(
        sandbox, package, "write",
        """
        import json, os
        try:
            open('/ngari/fakeparse/planted.py', 'w').write('x')
            wrote = True
        except OSError:
            wrote = False
        print(json.dumps({"wrote": wrote, "data": os.path.exists('/data')}))
        """,
    )  # fmt: skip
    assert result.output == {"wrote": False, "data": False}
    assert not (tmp_path / "fakeparse" / "planted.py").exists()


# -- failures, each a fixed word --------------------------------------------------------


def test_a_parse_that_opens_a_socket_is_killed(sandbox, package):
    for name, source in [
        ("net", "import socket\nsocket.socket()\nprint('{}')\n"),
        ("probe", ("import json, socket\ntry:\n    socket.socket()\nexcept OSError:\n"
                   "    print(json.dumps('refused'))\n")),
    ]:  # fmt: skip
        result = _run(sandbox, package, name, source)
        assert (
            not result.ok
            and result.reason == "seccomp_killed"
            and result.output is None
        )


def test_a_parse_that_runs_past_the_limit_is_killed(sandbox, package):
    result = _run(
        sandbox,
        package,
        "sleep",
        "import time\ntime.sleep(60)\n",
        limits={"timeout": 2},
    )
    assert not result.ok and result.reason == "timeout"
    assert result.elapsed_seconds < 10
    spin = _run(
        sandbox, package, "spin", "while True:\n    pass\n", limits={"timeout": 2}
    )
    assert not spin.ok and spin.reason in ("timeout", "cpu_limit")
    assert spin.elapsed_seconds < 10


def test_output_over_the_cap_is_refused_as_too_large(sandbox, package):
    result = _run(
        sandbox, package, "flood",
        "import json, sys\nsys.stdout.write(json.dumps('x' * (9 << 20)))\n",
    )  # fmt: skip
    assert not result.ok and result.reason == "too_large" and result.output is None
    at_cap = _run(
        sandbox, package, "full",
        "import json, sys\nsys.stdout.write(json.dumps('x' * ((8 << 20) - 2)))\n",
    )  # fmt: skip
    assert at_cap.ok and len(at_cap.output) == (8 << 20) - 2


def test_a_lower_output_cap_is_kept(sandbox, package):
    result = _run(sandbox, package, "small", "print('\"' + 'x' * 100 + '\"')\n",
                  limits={"output": 64})  # fmt: skip
    assert result.reason == "too_large"


def test_memory_over_the_limit_ends_the_parse(sandbox, package):
    result = _run(sandbox, package, "hog", "x = bytearray(600 << 20)\nprint('{}')\n")
    assert not result.ok and result.reason == "out_of_memory"
    lower = _run(sandbox, package, "hog2", "x = bytearray(200 << 20)\nprint('{}')\n",
                 limits={"memory": 128 << 20})  # fmt: skip
    assert lower.reason == "out_of_memory"
    fits = _run(sandbox, package, "fits", "x = bytearray(200 << 20)\nprint('{}')\n")
    assert fits.ok


def test_a_killed_parse_is_reported_as_killed(monkeypatch, package):
    # The allowlist does not let the module signal itself; the run is
    # killed from outside, as the kernel's out-of-memory killer would.
    monkeypatch.setattr(bwrap, "_BWRAP_PATH", "/usr/bin/bwrap")
    monkeypatch.setattr(bwrap, "_filter_error", lambda pipe: "")
    for code in (-9, 137):
        monkeypatch.setattr(
            bwrap, "_run_piped", lambda *a, code=code, **k: (code, b"{}", b"")
        )
        result = _run(bwrap.BwrapSandbox(), package, "echo", ECHO, b"x")
        assert not result.ok and result.reason == "killed"
    monkeypatch.setattr(bwrap, "_run_piped", lambda *a, **k: (0, b"{}", b""))
    assert _run(bwrap.BwrapSandbox(), package, "echo", ECHO, b"x").ok


@pytest.mark.parametrize(
    "source",
    [
        "print('not json')\n",
        'print(\'{"a": 1, "a": 2}\')\n',
        "print('[NaN]')\n",
        "print('[1] [2]')\n",
        "import sys\nsys.stdout.buffer.write(b'\"\\\\xff\"')\n",
        "import sys\nsys.stdout.buffer.write(b'\"\\xff\"')\n",
        "print('[' * 100000 + ']' * 100000)\n",
        "pass\n",  # no output at all
    ],
)
def test_output_that_is_not_one_json_document_is_bad_output(sandbox, package, source):
    result = _run(sandbox, package, "bad", source)
    assert not result.ok and result.reason == "bad_output" and result.output is None


def test_a_nonzero_exit_is_bad_exit_and_nothing_it_wrote_is_kept(
    sandbox, package, caplog
):
    caplog.set_level(logging.DEBUG)
    result = _run(
        sandbox, package, "leak",
        "import sys\ndata = sys.stdin.buffer.read()\nsys.stderr.buffer.write(data * 50)\n"
        "sys.stdout.buffer.write(data)\nsys.exit(3)\n",
        SECRET.encode(),
    )  # fmt: skip
    assert not result.ok and result.reason == "bad_exit"
    assert not hasattr(result, "stderr")
    assert SECRET not in repr(vars(result) if hasattr(result, "__dict__") else
                              [getattr(result, s) for s in result.__slots__])  # fmt: skip
    assert SECRET not in caplog.text


def test_a_memory_error_that_is_caught_and_printed_is_not_mistaken(sandbox, package):
    result = _run(
        sandbox,
        package,
        "word",
        "import sys\nsys.stderr.write('MemoryError')\nsys.exit(0)\n",
    )
    assert result.reason == "bad_output"  # exit 0, no document


def test_a_traceback_that_names_memory_error_is_out_of_memory_even_when_long(
    sandbox, package
):
    result = _run(
        sandbox, package, "long",
        "import sys\nsys.stderr.write('x' * 100000)\nraise MemoryError\n",
    )  # fmt: skip
    assert result.reason == "out_of_memory"


# -- no run without bubblewrap, nor without a filter ------------------------------------


@pytest.mark.parametrize("require", [True, False])
def test_without_bubblewrap_nothing_runs(monkeypatch, package, require):
    monkeypatch.setenv("NGARI_AIR_GAP", "0")
    monkeypatch.setattr(bwrap, "_BWRAP_PATH", None)
    monkeypatch.setattr(bwrap.subprocess, "Popen", _no_process)
    sandbox = bwrap.BwrapSandbox(require_bwrap=require)
    result = _run(sandbox, package, "echo", ECHO, b"x")
    assert not result.ok and result.reason == "sandbox_unavailable"


def _no_process(*args, **kwargs):
    raise AssertionError("a process was started")


def test_a_bwrap_that_cannot_be_started_is_sandbox_unavailable(monkeypatch, package):
    monkeypatch.setattr(bwrap, "_BWRAP_PATH", "/nonexistent/bwrap")
    sandbox = bwrap.BwrapSandbox(require_bwrap=False)
    result = _run(sandbox, package, "echo", ECHO, b"x")
    assert not result.ok and result.reason == "sandbox_unavailable"


def test_no_filter_for_this_machine_runs_nothing(monkeypatch, package):
    monkeypatch.setattr(bwrap, "_BWRAP_PATH", "/usr/bin/bwrap")
    monkeypatch.setattr(bwrap, "_level_program", lambda level: None)
    monkeypatch.setattr(bwrap.subprocess, "Popen", _no_process)
    result = _run(bwrap.BwrapSandbox(), package, "echo", ECHO, b"x")
    assert result.reason == "seccomp_not_installed"


def test_a_filter_that_is_not_installed_runs_nothing(sandbox, package, monkeypatch):
    real = bwrap._level_program

    def broken(level):
        program = real(level)
        return program[:-1] + [(0x06, 0, 0, 0x7FFF0000), (0xFFFF, 0, 0, 0)]

    monkeypatch.setattr(bwrap, "_level_program", broken)
    result = _run(sandbox, package, "echo", ECHO, b"x")
    assert not result.ok and result.reason == "seccomp_not_installed"


def test_a_run_that_never_reaches_the_filter_is_sandbox_not_started(
    sandbox, package, monkeypatch
):
    monkeypatch.setattr(bwrap, "_wrap_python", lambda *a, **k: "raise SystemExit(0)\n")
    result = _run(sandbox, package, "echo", ECHO, b"x")
    assert result.reason == "sandbox_not_started"


def test_a_cgroup_that_cannot_be_made_runs_nothing(monkeypatch, package, tmp_path):
    monkeypatch.setattr(bwrap.subprocess, "Popen", _no_process)
    sandbox = bwrap.BwrapSandbox(require_bwrap=True, cgroup=str(tmp_path / "none"))
    result = _run(sandbox, package, "echo", ECHO, b"x")
    assert result.reason == "cgroup_unavailable"


def test_an_error_inside_the_run_is_a_fixed_reason(monkeypatch, package):
    monkeypatch.setattr(bwrap, "_BWRAP_PATH", "/usr/bin/bwrap")

    def broken(*args, **kwargs):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(bwrap, "_run_piped", broken)
    result = _run(bwrap.BwrapSandbox(), package, "echo", ECHO, b"x")
    assert result.reason == "sandbox_not_started" and SECRET not in repr(result.reason)


def test_every_reason_is_a_listed_word():
    assert set(bwrap.MODULE_REASONS) == {
        "sandbox_unavailable", "sandbox_not_started", "seccomp_not_installed",
        "seccomp_killed", "cpu_limit", "cgroup_unavailable", "cgroup_not_joined",
        "out_of_memory", "timeout", "killed", "not_stopped", "too_large", "bad_exit",
        "bad_output",
    }  # fmt: skip


def test_a_run_that_cannot_be_stopped_is_a_fixed_reason_of_its_own(
    monkeypatch, package
):
    def stuck(*args, **kwargs):
        raise bwrap.RunNotStopped("the run could not be stopped")

    monkeypatch.setattr(bwrap, "_run_piped", stuck)
    result = _run(bwrap.BwrapSandbox(), package, "echo", ECHO, b"x")
    assert (result.ok, result.reason) == (False, "not_stopped")


# -- what it refuses to start -----------------------------------------------------------


def test_input_over_its_limit_is_refused_before_any_run(monkeypatch, package):
    monkeypatch.setattr(bwrap.subprocess, "Popen", _no_process)
    sandbox = bwrap.BwrapSandbox()
    result = _run(sandbox, package, "echo", ECHO, b"x" * 11, limits={"input": 10})
    assert result.reason == "too_large"
    big = _run(sandbox, package, "echo", ECHO, b"x" * ((32 << 20) + 1))
    assert big.reason == "too_large"


def test_the_limits_are_those_of_the_design():
    assert bwrap.MODULE_LIMITS == {
        "timeout": 20,
        "memory": 512 << 20,
        "tmpfs": 16 << 20,
        "input": 32 << 20,
        "output": 8 << 20,
    }
    assert bwrap.MODULE_MAX_STDERR == 2048
    assert bwrap.MODULE_SECCOMP_LEVEL == "allowlist"
    assert (bwrap.MODULE_MAX_INT_DIGITS, bwrap.MODULE_MAX_NUMBER) == (20, 64)


def test_the_run_gets_the_module_limits(sandbox, package):
    result = _run(
        sandbox, package, "limits",
        """
        import json, os, resource
        names = ["RLIMIT_AS", "RLIMIT_FSIZE", "RLIMIT_NPROC", "RLIMIT_NOFILE", "RLIMIT_CPU"]
        st = os.statvfs('/tmp')
        print(json.dumps({n: resource.getrlimit(getattr(resource, n))[0] for n in names}
                         | {"tmp": st.f_blocks * st.f_frsize}))
        """,
        limits={"timeout": 5},
    )  # fmt: skip
    assert result.output == {
        "RLIMIT_AS": 512 << 20, "RLIMIT_FSIZE": 16 << 20, "RLIMIT_NPROC": bwrap.MODULE_PROCESSES,
        "RLIMIT_NOFILE": bwrap.MODULE_OPEN_FILES, "RLIMIT_CPU": 5,
        "tmp": 16 << 20 if bwrap._sizes_tmpfs(bwrap._BWRAP_PATH) else result.output["tmp"],
    }  # fmt: skip


@pytest.mark.parametrize(
    "limits",
    [
        {"time": 1},
        {"timeout": 21},
        {"memory": (512 << 20) + 1},
        {"output": 0},
        {"input": -1},
        {"tmpfs": True},
        {"timeout": 1.5},
    ],
)
def test_a_limit_that_is_not_one_or_is_above_the_default_is_refused(limits, package):
    with pytest.raises(ValueError):
        bwrap.BwrapSandbox().run_module(
            package("echo", ECHO), b"", limits, package=package.path
        )


def test_the_default_limits_are_accepted_at_their_values():
    assert bwrap._module_limits(dict(bwrap.MODULE_LIMITS)) == bwrap.MODULE_LIMITS
    assert bwrap._module_limits({"timeout": 1})["timeout"] == 1


@pytest.mark.parametrize(
    "module", ["fakeparse", "os.system", "fakeparse.Echo", "fakeparse..echo", "other.echo",
               "fakeparse.echo;x", "fakeparse.1x", 7],
)  # fmt: skip
def test_a_module_outside_the_package_or_not_a_name_is_refused(module, package):
    package("echo", ECHO)
    with pytest.raises(ValueError):
        bwrap.BwrapSandbox().run_module(module, b"", package=package.path)


@pytest.mark.parametrize(
    "args", [("a b",), ("--x",), ("/etc",), ("",), ("x" * 33,), (1,)]
)
def test_an_argument_that_is_not_a_word_is_refused(args, package):
    with pytest.raises(ValueError):
        bwrap.BwrapSandbox().run_module(
            package("echo", ECHO), b"", args=args, package=package.path
        )


def test_input_that_is_not_bytes_is_refused(package):
    with pytest.raises(TypeError):
        bwrap.BwrapSandbox().run_module(
            package("echo", ECHO), "text", package=package.path
        )


def test_the_default_package_is_the_intake_package():
    assert bwrap.INTAKE_PACKAGE.endswith(os.path.join("core", "kernel", "intake"))
    assert os.path.isfile(os.path.join(bwrap.INTAKE_PACKAGE, "worker.py"))


def test_the_killed_exits_are_sigkill():
    assert set(bwrap._KILLED_EXITS) == {-signal.SIGKILL, 128 + signal.SIGKILL}


# -- a run cgroup -----------------------------------------------------------------------


@pytest.fixture
def parent_group():
    """A cgroup the test process may create run groups in, removed after."""
    import time

    from core.kernel.sandbox import cgroup

    path = f"/sys/fs/cgroup/ngari-test-{os.getpid()}-{os.urandom(4).hex()}"
    try:
        os.mkdir(path)
    except OSError as exc:
        pytest.skip(f"cannot create a cgroup here ({exc.strerror})")
    try:
        if not cgroup.probe(path)["ok"]:
            pytest.skip("cgroup limits cannot be used here")
        yield path
    finally:
        deadline = time.monotonic() + 5
        while True:
            for root, names, _files in os.walk(path, topdown=False):
                for name in names:
                    try:
                        with open(os.path.join(root, name, "cgroup.kill"), "w") as kill:
                            kill.write("1")
                    except OSError:
                        pass
                    try:
                        os.rmdir(os.path.join(root, name))
                    except OSError:
                        pass
            try:
                os.rmdir(path)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise


def test_a_configured_cgroup_holds_the_run_and_goes_after_it(
    sandbox, package, parent_group
):
    with_group = bwrap.BwrapSandbox(require_bwrap=True, cgroup=parent_group)
    result = _run(
        with_group, package, "where",
        "import json\nprint(json.dumps(open('/proc/self/cgroup').read()))\n",
    )  # fmt: skip
    assert result.ok, result.reason
    group = result.output.strip().split("::", 1)[1]
    assert group.startswith(parent_group.removeprefix("/sys/fs/cgroup") + "/run-")
    assert [n for n in os.listdir(parent_group) if n.startswith("run-")] == []
    with open(os.path.join(parent_group, "cgroup.subtree_control")) as f:
        assert "memory" in f.read()


def test_a_run_that_cannot_join_its_cgroup_runs_nothing(
    sandbox, package, parent_group, monkeypatch
):
    from core.kernel.sandbox import cgroup

    monkeypatch.setattr(cgroup, "_JOIN", "import sys\nsys.exit(3)\n")
    with_group = bwrap.BwrapSandbox(require_bwrap=True, cgroup=parent_group)
    result = _run(with_group, package, "echo", ECHO, b"x")
    assert not result.ok and result.reason == "cgroup_not_joined"


def test_a_command_the_join_step_cannot_start_is_sandbox_unavailable(
    sandbox, package, parent_group, monkeypatch
):
    monkeypatch.setattr(bwrap, "_BWRAP_PATH", "/nonexistent/bwrap")
    with_group = bwrap.BwrapSandbox(require_bwrap=True, cgroup=parent_group)
    result = _run(with_group, package, "echo", ECHO, b"x")
    assert not result.ok and result.reason == "sandbox_unavailable"


def test_the_run_cgroup_gets_the_module_memory_limit(
    sandbox, package, parent_group, monkeypatch
):
    from core.kernel.sandbox import cgroup

    asked = []
    real = cgroup.RunGroup

    def spy(parent, **limits):
        asked.append(limits)
        return real(parent, **limits)

    monkeypatch.setattr(cgroup, "RunGroup", spy)
    with_group = bwrap.BwrapSandbox(require_bwrap=True, cgroup=parent_group)
    result = _run(with_group, package, "echo", ECHO, b"x", limits={"memory": 128 << 20})
    assert result.ok
    assert asked == [{"memory_max": 128 << 20, "pids_max": bwrap.MODULE_PROCESSES}]


def test_the_cgroup_of_a_module_run_is_finished_before_its_status_is_read(
    sandbox, package, monkeypatch
):
    from core.kernel.sandbox import cgroup

    order = []

    class Group:
        pass_fds = ()

        def __init__(self, parent, **limits):
            pass

        def command(self, cmd):
            return cmd

        def finish(self):
            order.append("finish")
            return cgroup.Outcome(True, True, 0, True)

    real = bwrap._filter_error
    monkeypatch.setattr(cgroup, "RunGroup", Group)
    monkeypatch.setattr(
        bwrap, "_filter_error", lambda pipe: order.append("read") or real(pipe)
    )
    with_group = bwrap.BwrapSandbox(require_bwrap=True, cgroup="/unused")
    result = _run(with_group, package, "echo", ECHO, b"x")
    assert result.ok
    assert order[:2] == ["finish", "read"]


def test_the_interpreter_runs_isolated(sandbox, package):
    result = _run(
        sandbox, package, "flags",
        "import json, sys\nprint(json.dumps([sys.flags.isolated, sys.flags.dont_write_bytecode]))\n",
    )  # fmt: skip
    assert result.output == [1, 1]


def test_a_module_that_writes_before_it_reads_does_not_stall_the_pipe(sandbox, package):
    data = b"y" * (2 << 20)
    old = signal.signal(signal.SIGALRM, lambda *a: pytest.fail("the pipe stalled"))
    signal.alarm(60)
    try:
        _chatty(sandbox, package, data)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


def _chatty(sandbox, package, data):
    result = _run(
        sandbox, package, "chatty",
        "import json, sys\nsys.stdin.buffer.read(4096)\n"
        "sys.stdout.write(json.dumps('x' * (2 << 20))[:-1])\n"
        "sys.stdout.write('\"')\nsys.stdin.buffer.read()\n",
        data, limits={"timeout": 10},
    )  # fmt: skip
    assert result.ok, result.reason
    assert len(result.output) == 2 << 20


def test_the_worker_loads_no_site_module(sandbox, package):
    result = _run(
        sandbox, package, "site",
        "import json, sys\nprint(json.dumps([sys.flags.no_site, 'site' in sys.modules,"
        " 'sitecustomize' in sys.modules, 'usercustomize' in sys.modules]))\n",
    )  # fmt: skip
    assert result.output == [1, False, False, False]


@pytest.mark.parametrize(
    ("printed", "ok"),
    [
        ("[" + "9" * 20 + "]", True),
        ("[-" + "9" * 20 + "]", True),
        ("[" + "9" * 21 + "]", False),
        ("[" + "9" * 100000 + "]", False),
        ("[0." + "1" * 62 + "]", True),
        ("[0." + "1" * 63 + "]", False),
    ],
)
def test_long_numbers_in_the_document_are_bad_output(sandbox, package, printed, ok):
    result = _run(sandbox, package, "num", f"print({printed!r})\n")
    assert result.ok is ok
    assert result.reason == ("" if ok else "bad_output")
