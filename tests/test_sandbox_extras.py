"""What a run may be given beyond its code (docs/SANDBOX.md, Descriptors,
variables and files): descriptors it inherits, NGARI_ variables and PYTHONPATH,
and files bound read-only under /ngari/. Each is checked before anything runs
and needs bubblewrap."""

import os
import shutil
import socket

import pytest

from core.kernel.sandbox import BwrapSandbox
from core.kernel.sandbox import bwrap as bwrap_mod
from core.kernel.sandbox.bwrap import MAX_INHERITED, _run_extras

BWRAP = shutil.which("bwrap") is not None
requires_bwrap = pytest.mark.skipif(
    not BWRAP and os.environ.get("NGARI_REQUIRE_BWRAP") != "1",
    reason="bubblewrap not installed; namespace tests skipped "
    "(set NGARI_REQUIRE_BWRAP=1 to fail instead)",
)


def test_no_extras_is_no_descriptor_no_variable_and_no_file():
    assert _run_extras((), None, ()) == ((), {}, [])
    assert _run_extras([], {}, []) == ((), {}, [])


def test_the_extras_that_are_valid_are_given_back_as_they_are():
    fds, env, binds = _run_extras(
        [3, 9], {"NGARI_A": "x", "PYTHONPATH": "/ngari"}, [("/a/b", "/ngari/b.py")]
    )
    assert (fds, env, binds) == (
        (3, 9),
        {"NGARI_A": "x", "PYTHONPATH": "/ngari"},
        [("/a/b", "/ngari/b.py")],
    )


@pytest.mark.parametrize(
    "fds",
    [
        [0],
        [1],
        [2],
        [-1],
        [3, 3],
        [True],
        ["4"],
        [3.0],
        list(range(3, 4 + MAX_INHERITED)),
    ],
)
def test_a_descriptor_that_is_not_a_whole_number_from_3_once_is_refused(fds):
    with pytest.raises(ValueError):
        _run_extras(fds, None, ())


def test_as_many_descriptors_as_the_limit_are_taken():
    assert len(_run_extras(range(3, 3 + MAX_INHERITED), None, ())[0]) == MAX_INHERITED


@pytest.mark.parametrize(
    "env",
    [
        {"PATH": "/x"},
        {"HOME": "/x"},
        {"LD_PRELOAD": "/x"},
        {"ngari_a": "x"},
        {"NGARI_": "x"},
        {"NGARI_A B": "x"},
        {"NGARI_A": 1},
        {"NGARI_A": "a\0b"},
        {"NGARI_A": "x" * 4097},
        {1: "x"},
        {"PYTHONPATH ": "x"},
    ],
)
def test_a_variable_that_is_not_an_ngari_one_or_pythonpath_is_refused(env):
    with pytest.raises(ValueError):
        _run_extras((), env, ())


def test_a_value_as_long_as_the_limit_is_taken():
    assert _run_extras((), {"NGARI_A": "x" * 4096}, ())[1]["NGARI_A"] == "x" * 4096


@pytest.mark.parametrize(
    "bind",
    [
        ("relative", "/ngari/a.py"),
        ("/a/b", "/etc/a.py"),
        ("/a/b", "/ngari"),
        ("/a/b", "ngari/a.py"),
        ("/a/b", "/ngari/../etc/a.py"),
        ("/a/b", "/ngari/x/../../etc"),
        ("/a/b\0", "/ngari/a.py"),
        ("/a/b", "/ngari/a\0.py"),
        (1, "/ngari/a.py"),
        ("/a/b", 1),
        ("/a/b",),
    ],
)
def test_a_file_that_is_not_bound_under_ngari_is_refused(bind):
    with pytest.raises(ValueError):
        _run_extras((), None, [bind])


def test_a_bad_extra_stops_the_call_before_anything_runs(monkeypatch):
    ran = []
    monkeypatch.setattr(bwrap_mod, "_run_capped", lambda *a, **k: ran.append(1))
    sandbox = BwrapSandbox(timeout=5)
    for extras in (
        {"inherit_fds": [1]},
        {"env": {"PATH": "x"}},
        {"bind_files": [("a", "b")]},
    ):
        with pytest.raises(ValueError):
            sandbox.execute_python("print(1)", **extras)
    assert ran == []


def test_extras_are_refused_where_there_is_no_bubblewrap_and_nothing_runs(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(bwrap_mod, "_has_bwrap", lambda: False)
    marker = tmp_path / "ran"
    code = f"open({str(marker)!r}, 'w').close()"
    sandbox = BwrapSandbox(timeout=5, require_bwrap=False)
    a, b = socket.socketpair()
    try:
        for extras in (
            {"inherit_fds": [b.fileno()]},
            {"env": {"NGARI_A": "x"}},
            {"bind_files": [(str(marker), "/ngari/a")]},
        ):
            result = sandbox.execute_python(code, **extras)
            assert (result.error, result.exit_code) == ("sandbox_unavailable", -1)
            assert "descriptors, variables or files" in result.stderr
            assert "NGARI_SANDBOX_REQUIRE_BWRAP" not in result.stderr
    finally:
        a.close()
        b.close()
    assert not marker.exists()
    # With bubblewrap required the refusal says so, as it does with no extras.
    required = BwrapSandbox(timeout=5, require_bwrap=True)
    result = required.execute_python("print(1)", env={"NGARI_A": "x"})
    assert result.error == "sandbox_unavailable"
    assert "NGARI_SANDBOX_REQUIRE_BWRAP" in result.stderr


@requires_bwrap
def test_a_descriptor_is_inherited_under_its_number_and_stays_the_callers():
    a, b = socket.socketpair()
    try:
        code = f"import os\nos.write({b.fileno()}, b'ping')\nprint(os.read({b.fileno()}, 4))"
        a.sendall(b"pong")
        result = BwrapSandbox(timeout=20).execute_python(code, inherit_fds=[b.fileno()])
        assert result.stdout == "b'pong'\n" and result.error == ""
        assert a.recv(4) == b"ping"
        assert b.fileno() >= 3
        b.sendall(b"again")  # the caller's copy is open still
        assert a.recv(5) == b"again"
    finally:
        a.close()
        b.close()


@requires_bwrap
def test_a_run_without_a_descriptor_has_none_and_a_run_with_one_has_that_one_only():
    a, b = socket.socketpair()
    probe = (
        "import os\n"
        "print([fd for fd in range(3, 64) if os.path.exists(f'/proc/self/fd/{fd}')])"
    )
    try:
        sandbox = BwrapSandbox(timeout=20)
        assert sandbox.execute_python(probe, seccomp_level="").stdout == "[]\n"
        held = sandbox.execute_python(probe, seccomp_level="", inherit_fds=[b.fileno()])
        assert held.stdout == f"[{b.fileno()}]\n"
    finally:
        a.close()
        b.close()


@requires_bwrap
def test_the_variables_are_in_the_environment_and_no_other_of_the_callers_is():
    code = (
        "import os\n"
        "print(os.environ.get('NGARI_A'), os.environ.get('PYTHONPATH'), "
        "os.environ.get('NGARI_TEST_OUTSIDE'), sorted(os.environ))"
    )
    os.environ["NGARI_TEST_OUTSIDE"] = "leaks"
    try:
        result = BwrapSandbox(timeout=20).execute_python(
            code, env={"NGARI_A": "1", "PYTHONPATH": "/ngari"}
        )
    finally:
        del os.environ["NGARI_TEST_OUTSIDE"]
    assert result.stdout.startswith("1 /ngari None ")
    assert "NGARI_A" in result.stdout and "leaks" not in result.stdout


@requires_bwrap
def test_a_file_is_bound_read_only_under_ngari_and_imported_by_pythonpath(tmp_path):
    module = tmp_path / "helper.py"
    module.write_text("VALUE = 42\n")
    code = (
        "import os, helper\n"
        "print(helper.VALUE, sorted(os.listdir('/ngari')))\n"
        "try:\n"
        "    os.open('/ngari/helper.py', os.O_WRONLY)\n"
        "except OSError as exc:\n"
        "    print('read only', exc.errno)\n"
    )
    result = BwrapSandbox(timeout=20).execute_python(
        code,
        env={"PYTHONPATH": "/ngari"},
        bind_files=[(str(module), "/ngari/helper.py")],
    )
    first, second = result.stdout.splitlines()
    assert first == "42 ['helper.py']"
    assert second in ("read only 30", "read only 13", "read only 1")
    # Nothing is bound when the caller binds nothing, and nothing is left.
    after = BwrapSandbox(timeout=20).execute_python(
        "import os\nprint(os.path.exists('/ngari'))"
    )
    assert after.stdout == "False\n"
    assert module.read_text() == "VALUE = 42\n"


@requires_bwrap
def test_the_binds_of_the_sandbox_and_of_the_call_both_hold(tmp_path):
    one, two = tmp_path / "one", tmp_path / "two"
    one.mkdir()
    two.mkdir()
    (one / "a.txt").write_text("a")
    (two / "b.txt").write_text("b")
    sandbox = BwrapSandbox(timeout=20, extra_ro_binds=[(str(one), "/data")])
    result = sandbox.execute_python(
        "import os\nprint(sorted(os.listdir('/data')), sorted(os.listdir('/ngari')))",
        bind_files=[(str(two / "b.txt"), "/ngari/b.txt")],
    )
    assert result.stdout == "['a.txt'] ['b.txt']\n"


def test_a_variable_name_of_the_longest_length_is_taken_and_one_longer_is_not():
    longest = "NGARI_" + "A" * 64
    assert _run_extras((), {longest: "x"}, ())[1] == {longest: "x"}
    with pytest.raises(ValueError):
        _run_extras((), {longest + "A": "x"}, ())


def test_a_file_bound_in_a_directory_below_ngari_is_taken():
    assert _run_extras((), None, [("/a/b", "/ngari/d/e.py")])[2] == [
        ("/a/b", "/ngari/d/e.py")
    ]
    assert _run_extras((), None, [("/a/b", "/ngari/..d/e.py")])[2]  # not a parent


def test_a_bubblewrap_that_cannot_start_refuses_a_run_with_extras_and_runs_one_without(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(bwrap_mod, "_BWRAP_PATH", str(tmp_path / "no-such-bwrap"))
    sandbox = BwrapSandbox(timeout=5, require_bwrap=False)
    refused = sandbox.execute_python("print(1)", env={"NGARI_A": "x"})
    assert (refused.error, refused.exit_code) == ("sandbox_unavailable", -1)
    assert "descriptors, variables or files" in refused.stderr
    plain = sandbox.execute_python("print(1)")  # the fallback, as it always was
    assert plain.stdout == "1\n" and plain.error == ""
    required = BwrapSandbox(timeout=5, require_bwrap=True)
    result = required.execute_python("print(1)", env={"NGARI_A": "x"})
    assert "NGARI_SANDBOX_REQUIRE_BWRAP" in result.stderr


@requires_bwrap
def test_the_caller_s_own_variables_stay_out_of_a_run_that_is_given_some():
    os.environ["NGARI_TEST_LEAK"] = "leaks"
    try:
        result = BwrapSandbox(timeout=20).execute_python(
            "import os\nprint(sorted(k for k in os.environ if k.startswith('NGARI')))",
            env={"NGARI_A": "1"},
        )
    finally:
        del os.environ["NGARI_TEST_LEAK"]
    assert result.stdout == "['NGARI_A']\n"
