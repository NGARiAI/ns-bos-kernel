"""install.sh: the installer and the kernel share one directory by default
($NSBOS_PREFIX, ~/.ngari/kernel), so its uninstall advice must not delete the
kernel's data and key along with the code."""

import re
from pathlib import Path

SCRIPT = (Path(__file__).resolve().parent.parent / "install.sh").read_text()


def test_the_default_prefix_is_the_kernels_default_data_dir():
    assert 'PREFIX="${NSBOS_PREFIX:-$HOME/.ngari/kernel}"' in SCRIPT
    assert "NGARI_DATA_DIR=$PREFIX" in SCRIPT


def test_uninstall_removes_only_what_the_installer_wrote():
    line = next(ln for ln in SCRIPT.splitlines() if "Uninstall:" in ln)
    targets = re.findall(r"\$PREFIX\S*", line)
    assert targets == ["$PREFIX/src", "$PREFIX/venv"], line


def test_the_closing_message_names_the_keys_to_back_up_for_each_provider():
    text = " ".join(SCRIPT.split())
    assert (
        "The first start makes the encryption keys in $PREFIX/sovereign/keys/" in text
    )
    assert "the key is $PREFIX/sovereign/keys/master.key" in text
    assert "NGARI_KEY_PROVIDER=tpm2 or passphrase it is a keystore.json" in text
    assert "Back them up somewhere other than this machine" in text
    assert "keys export-recovery" in text


def test_the_installer_closes_what_it_makes_to_group_and_others():
    lines = SCRIPT.splitlines()
    set_line = lines.index("set -euo pipefail")
    assert "umask 022" in lines[set_line + 1 : set_line + 6]
    assert (
        set_line
        < lines.index("umask 022")
        < next(i for i, ln in enumerate(lines) if ln.startswith("REPO="))
    )


def test_the_readme_gives_the_command_that_closes_an_existing_tree():
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text()
    assert 'chmod -R go-w "${PREFIX:?set PREFIX to the install prefix}/src"' in readme


def test_the_readme_closes_the_prefix_and_its_parent_too_and_says_what_the_prefix_is():
    readme = " ".join(
        (Path(__file__).resolve().parent.parent / "README.md").read_text().split()
    )
    assert (
        'chmod go-w "${PREFIX:?set PREFIX to the install prefix}" '
        '"$(dirname "${PREFIX:?set PREFIX to the install prefix}")"' in readme
    )
    assert "`$PREFIX` is the install prefix (default `~/.ngari/kernel`)" in readme
