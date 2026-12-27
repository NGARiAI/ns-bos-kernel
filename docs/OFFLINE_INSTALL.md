# Offline install

A machine with no network installs the kernel from one medium: a kit of the
kernel wheel, every locked dependency as a wheel, a `SHA256SUMS` over all of
it and, for a signed release, the release signature. It is built once on a
connected machine and carried over on a disk. The target needs Python and no
network, and nothing is fetched at any step.

## What the kit holds

`make offline-kit` (`scripts/offline_kit.py`) writes three files into
`dist/offline-kit`: the kit directory `ns-bos-offline-kit-X.Y.Z`, a tar archive
of it and `ns-bos-offline-kit-X.Y.Z.tar.sha256`, the archive's checksum. The
kit holds:

| Path | Content |
|------|---------|
| `wheels/` | the kernel wheel and one wheel for each package in `core/kernel/requirements.txt` |
| `requirements.txt` | the hash-pinned lock, byte for byte |
| `kernel.txt` | the kernel wheel as a hash-pinned requirement |
| `release/` | with a signed release only: the wheel, source tarball, SBOM, `SHA256SUMS` and `SHA256SUMS.sig` |
| `tools/release.py` | a copy of the release verifier (`RELEASING.md`) |
| `install.py` | a copy of the installer, `scripts/offline_kit_install.py` |
| `KIT_INFO` | the version, the Python, platform and C library the kit is for, and whether it is signed |
| `README.txt` | the steps below |
| `SHA256SUMS` | a checksum of every other file |

The kit does not carry the management console: no wheel of the console's
lock and no `ns-bos-console` wheel (`KNOWN_LIMITATIONS.md`).

The kit holds no model. The build stops when a wheel is not named in the
lock, when a wheel's hash is not one the lock pins, when a lock line is
anything but a comment, a `name==version` pin or a `--hash=sha256:` line of
one, and when the kernel wheel holds a file outside `core/kernel/`. Two
further checks work from names and claim no more than that: the build stops
when a lock entry starts with one of the cloud SDK names listed in
`CLOUD_SDK_PREFIXES` of `scripts/offline_kit.py`, compared as PEP 503 names,
and when a path in the kernel wheel contains `connector`. A cloud SDK that is
not on the list, or connector code under another name, passes them.

The same inputs give the same kit. The archive lists its entries by name and
carries one time, no owner and fixed modes. The time is `SOURCE_DATE_EPOCH`
when set. Otherwise, with a release, it is the time of the lock inside the
release's source tarball, which `git archive` sets to the commit time of the
release; without one it is the commit time of the checkout. The kernel wheel
is the reproducible build of `scripts/release.py`, and the dependency wheels
are the bytes the lock pins. `install.py` and `tools/release.py` are the
copies of the checkout that builds the kit, so build a release's kit from a
checkout of that release.

## Build the kit

On a connected machine like the target: the same Python minor version and
implementation, the same machine and system, and a C library that is the
target's or older (What it does not cover):

    make offline-kit

The kernel wheel is built from the tracked files of a clean tree
(`ALLOW_DIRTY=1` to build from a dirty one). The dependency wheels come from
`pip download --require-hashes --no-deps --only-binary=:all:` against the lock,
so pip refuses a wheel whose hash the lock does not list. A locked package
may be absent only when its environment marker is false for the building
interpreter.

To carry a release the maintainer signed (`RELEASING.md`), download it and
give its directory and the release public key:

    gh release download vX.Y.Z --repo OWNER/REPO --dir vX.Y.Z
    make offline-kit RELEASE_DIR=vX.Y.Z KEY=ngari-release.pub

The directory may hold the wheel, the source tarball, the SBOM, `SHA256SUMS`
and `SHA256SUMS.sig` and nothing else, and the build stops on any other file.
Each file must match `SHA256SUMS`. With `KEY`, `release.py verify` must accept
the signature before anything is built. Without `KEY` the signature is copied
unchecked and the build says so; the target checks it either way. The wheel
is the release's wheel, the dependency lock is the one inside the release's
source tarball, and the kit carries those five files. Without a
`SHA256SUMS.sig` in that directory the kit holds no signature.

## Install on the target

Every file on the medium is content that whoever wrote the medium chose:
the wheels, `SHA256SUMS`, `KIT_INFO`, `README.txt`, and also `install.py`
and `tools/release.py`. A check that a file of the kit makes on the kit
shows damage in transit. It does not show that the kit is the maintainer's.
So what authenticates a kit comes from outside the medium, and no file of
the kit runs before it is authenticated. Take these steps from a copy of
this page you trust, not from the `README.txt` of a kit you have not yet
checked.

A medium can also answer two reads of one file with different bytes, and an
archive can hold links that lead back to the medium. So the archive is
copied off the medium once, into a new directory that only the operator can
enter, and every later step reads that copy.

An archive also records an owner and a mode for each member, and for the
directory it is unpacked into. The operator is usually root, and root's
`tar` applies them unless told not to: a set-id program owned by root would
stay behind, and the unpack directory could be opened to other users, who
could then change a wheel between the installer's check and pip. So `tar`
runs with `--no-same-owner --no-same-permissions --no-xattrs --no-acls
--no-selinux` under `umask 077`, and no option comes from `TAR_OPTIONS`,
because the command runs with an empty environment. Three checks follow it. `find` must run
without error and list nothing: it lists anything in the unpack directory,
the directory included, that is not a regular file or a directory, that has
a set-id or sticky bit or is writable by group or others, that the operator
does not own, or that is a file with a second hard link. Then the mode of
the unpack directory itself must still be 700.

Each procedure below is two lines that set values and one command. Mount
the medium yourself, at a path that you type, for instance `mount -o
ro,nosuid,nodev,noexec /dev/sdX1 /mnt/kit`, and set `MEDIUM` to that path.
Do not use a path that a desktop made from the label of the medium, such as
`/run/media/root/LABEL`, and do not paste a file name from the medium:
whoever wrote the medium chose those characters, and a `$(...)`, a backtick
or a `!` in them runs in your root shell before the command can check
anything. Type the version into `V` by hand. Both values stay inside the
single quotes the lines show, where the shell reads every character as
itself. A path that holds a single quote cannot be used: mount the medium
at another path. The command takes both values as arguments, so neither
becomes part of its text, and its first two checks stop it unless `V` is a
version such as `1.2.3` or `1.2.3rc1` and `MEDIUM` is an absolute path with
no control character. Do not write a path or a version into the command
itself.

The command is a `bash` that stops at the first step that fails. Paste the
two lines and the whole command into a root shell opened with `sudo -i` or
`su -`. `sudo -s` and plain `su` are not enough: they leave the invoking
user's `PATH` and variables in the shell that reads the two lines and starts
the command. `sudo` in front of single lines is not enough either: a check
that runs as another user cannot look into the directory, and a line typed
alone does not stop the next one. The command starts through `/usr/bin/env -i` with `PATH` set to the system
directories, so no variable of the shell reaches it: not `PATH`, not
`BASH_ENV`, not `SHELLOPTS`, not `TAR_OPTIONS`. It sets its trap, takes the
two values and checks them, all without running a program, and then changes
to `/`, so no tool is looked up on the medium. With that `PATH`, `python3`
is the one in `/usr/bin` or `/bin`, and a `python3` in `/usr/local/bin` is
not found. To install with another Python, write its full path in place of
`python3` in the steps that run it; the environment is made with the Python
that runs the installer. Before the archive is copied, it must be a regular
file and not a link, so a link or a pipe on the medium is not read. When a step fails, the command prints
a line that starts with `STOP` and names the step, runs nothing after it and
ends with a status that is not 0. It prints `KIT-OK` when every step before
the installer passed, and only then runs the installer. Without `KIT-OK` on
the screen the installer did not run and nothing was installed by it. The
directories are made with `mkdir -m 700`, which fails when the path exists,
whether as a directory or a link that another user put there: the command
then stops before it copies anything. After a `STOP`, remove the directories
under `/var/tmp` with the `rm -rf` command that ends the steps, once you
have checked that they are yours. The same command ends a good install. The
environment itself is made under `umask 022`. No step runs with the kit as
its directory, and `python3 -I` keeps the directory of a script, the current
directory and `PYTHON*` variables out of Python's module path.

A page shown in a browser can add a space after a `\` that ends a line, or
a line can be lost in copying, and the lines after it are then not part of
the step. A step that copies or installs is therefore one line, or refuses
when any of its lines is missing. The installer has no default for `--venv`
and no `--help`; `--kit` is on one line with `--require-signature`, which
refuses a run without `--key`; and `--key` refuses a run without
`--release-script`, which is the last line. The installer step for a kit
with no signature is one line. After any `STOP`, the `rm -rf` that ends the
steps removes everything the command wrote outside `/opt/ns-bos`.

The unpack directory ends up holding the archive and its content, about
twice the size of the archive, which `ls -l` on the medium shows; a kit of
this tree is some tens of megabytes. `tar` has no limit of its own, so an
archive from a source you do not trust can fill `/var/tmp` or use up its
inodes before any check runs. Where that matters, mount a filesystem of
fixed size for the purpose, for instance `mount -t tmpfs -o
size=1g,nr_inodes=100000,mode=700 tmpfs /mnt/ns-bos-kit`, and use paths
under it in place of `/var/tmp`. That keeps a hostile archive from filling
anything else. It does not make the unpacking succeed, and it authenticates
nothing.

`/media/offline` stands for the medium and `/root/ns-bos-trusted` for a
directory whose content did not travel on it. `python3` needs the `venv`
module (Debian and Ubuntu: `python3-venv`). `/opt/ns-bos` and the
directories under `/var/tmp` must not exist.

### A signed kit

Bring three things from outside the medium:

- the release public key `ngari-release.pub`, from the maintainer;
- its fingerprint as the maintainer publishes it;
- a copy of `scripts/release.py` you already trust, for instance from a
  release you verified before. It must be the `release.py` of a release
  whose source tarball holds `scripts/offline_kit_install.py`: the installer
  needs its `verify_release` to take the version, and stops with a message
  when it does not. `RELEASING.md` (Verify a release) gives the same checks
  by hand with `ssh-keygen` and `sha256sum` where there is none.

Put the key and `release.py` in `/root/ns-bos-trusted`. Then:

    MEDIUM='/media/offline'
    V='X.Y.Z'
    /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/bash -euo pipefail -c '
    trap "echo \"STOP: this step failed and no later step ran: \$BASH_COMMAND\" >&2" ERR
    medium=$1 v=$2
    [[ $v =~ ^[0-9]+[.][0-9]+[.][0-9]+((a|b|rc)[0-9]+)?$ ]]
    [[ $medium =~ ^/[^[:cntrl:]]*$ ]]
    cd /
    umask 077
    mkdir -m 700 /var/tmp/ns-bos-kit /var/tmp/ns-bos-installer
    src="$medium/ns-bos-offline-kit-$v.tar"
    [[ -f $src && ! -L $src ]]
    cp "$src" /var/tmp/ns-bos-kit/
    tar --no-same-owner --no-same-permissions --no-xattrs --no-acls --no-selinux \
        -xf "/var/tmp/ns-bos-kit/ns-bos-offline-kit-$v.tar" -C /var/tmp/ns-bos-kit
    found=$(find /var/tmp/ns-bos-kit \( ! -type f ! -type d -o -perm /7022 \
        -o ! -user "$(id -u)" -o -type f -links +1 \) -print)
    test -z "$found"
    test "$(stat -c %a /var/tmp/ns-bos-kit)" = 700
    cp -R "/var/tmp/ns-bos-kit/ns-bos-offline-kit-$v/release" /var/tmp/ns-bos-installer/release
    python3 -I /root/ns-bos-trusted/release.py verify \
        --dir /var/tmp/ns-bos-installer/release \
        --key /root/ns-bos-trusted/ngari-release.pub --version "$v"
    tar --no-same-owner --no-same-permissions --no-xattrs --no-acls --no-selinux \
        -xzf "/var/tmp/ns-bos-installer/release/ns-bos-kernel-$v.tar.gz" \
        -C /var/tmp/ns-bos-installer "ns-bos-kernel-$v/scripts/offline_kit_install.py"
    echo KIT-OK
    umask 022
    python3 -I "/var/tmp/ns-bos-installer/ns-bos-kernel-$v/scripts/offline_kit_install.py" \
        --require-signature --kit "/var/tmp/ns-bos-kit/ns-bos-offline-kit-$v" \
        --venv /opt/ns-bos --expect-version "$v" \
        --key /root/ns-bos-trusted/ngari-release.pub \
        --release-script /root/ns-bos-trusted/release.py
    /opt/ns-bos/bin/ns-bos --help
    rm -rf /var/tmp/ns-bos-kit /var/tmp/ns-bos-installer
    ' _ "$MEDIUM" "$V"

What is true after each step:

| Step | True after it | Not authenticated |
|------|---------------|-------------------|
| `cp` of the archive | the medium is not read again | the copy and everything in it |
| `tar -xf` | the copy is unpacked with the operator as owner and no mode beyond 0700; no file of the kit has run | every file of the kit |
| `find` and the two `test` commands | the unpack directory is the operator's and mode 700, and holds only regular files and directories of the operator's with no set-id, sticky, group-write or other-write bit and no second hard link, so no path in it leads back to the medium or elsewhere and no other user can change it | every file of the kit |
| `cp -R` of `release/` | the installer directory holds its own copy of the release files | that copy |
| `release.py verify` | the three files in the installer directory's `release/` are the X.Y.Z release that the key signed: the wheel, the source tarball and the SBOM | the unpacked kit, its `release/` included |
| `tar -xzf` | the installer is a file of the tarball that was just verified, read from the same copy | the unpacked kit |
| `echo KIT-OK` | every step above passed | the unpacked kit outside `release/` |
| the installer | it verifies the kit's own `release/` with the same key and verifier; `wheels/` holds the signed kernel wheel, `kernel.txt` pins it, `requirements.txt` is the lock of the signed tarball | `KIT_INFO` apart from the version, `README.txt`, `install.py`, `tools/release.py`: none of them is run or installed |
| pip, inside the installer | each dependency wheel has a hash that the signed lock pins | |
| `rm -rf` | the unpacked kit and the installer copy are gone | |

`release.py verify` and the installer both print the key's SHA-256
fingerprint. Compare it with the published one, or give the installer
`--key-fingerprint SHA256:...` and it stops when the key has another. The
checks rest on the key, on `release.py`, on the Python of the target and on
its `ssh-keygen`, `tar`, `cp` and `find`, all from outside the medium.
The `release.py` of this tree looks for `ssh-keygen` in `/usr/bin` and `/bin`
only, so a file of that name in the current directory or elsewhere on `PATH`
does not run. The lookup is fixed on purpose and has no setting. Where the
system keeps `ssh-keygen` elsewhere (NixOS, Guix, a build under
`/usr/local`), link the one you trust into `/usr/bin` as root, by its full
path, before the steps: `ln -s /full/path/to/ssh-keygen /usr/bin/ssh-keygen`.
`--version` and `--expect-version` name the release you mean to install: an
older release, signed as well, is refused.

### A kit with no signature

Nothing in an unsigned kit authenticates it. The one check that does is the
archive's SHA-256 against a value that reached the target apart from the
medium. The `.tar.sha256` file that the build writes holds that value; a copy
that travelled on the medium with the archive shows damage only. Put a copy
that came another way in `/root/ns-bos-trusted`. Then:

    MEDIUM='/media/offline'
    V='X.Y.Z'
    /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/bash -euo pipefail -c '
    trap "echo \"STOP: this step failed and no later step ran: \$BASH_COMMAND\" >&2" ERR
    medium=$1 v=$2
    [[ $v =~ ^[0-9]+[.][0-9]+[.][0-9]+((a|b|rc)[0-9]+)?$ ]]
    [[ $medium =~ ^/[^[:cntrl:]]*$ ]]
    cd /
    umask 077
    mkdir -m 700 /var/tmp/ns-bos-kit
    src="$medium/ns-bos-offline-kit-$v.tar"
    [[ -f $src && ! -L $src ]]
    cp "$src" /var/tmp/ns-bos-kit/
    cd /var/tmp/ns-bos-kit
    sha256sum -c "/root/ns-bos-trusted/ns-bos-offline-kit-$v.tar.sha256"
    cd /
    tar --no-same-owner --no-same-permissions --no-xattrs --no-acls --no-selinux \
        -xf "/var/tmp/ns-bos-kit/ns-bos-offline-kit-$v.tar" -C /var/tmp/ns-bos-kit
    found=$(find /var/tmp/ns-bos-kit \( ! -type f ! -type d -o -perm /7022 \
        -o ! -user "$(id -u)" -o -type f -links +1 \) -print)
    test -z "$found"
    test "$(stat -c %a /var/tmp/ns-bos-kit)" = 700
    echo KIT-OK
    umask 022
    python3 -I "/var/tmp/ns-bos-kit/ns-bos-offline-kit-$v/install.py" --venv /opt/ns-bos --expect-version "$v"
    /opt/ns-bos/bin/ns-bos --help
    rm -rf /var/tmp/ns-bos-kit
    ' _ "$MEDIUM" "$V"

The checksum is computed on the copy, and the copy is what `tar` unpacks,
with the same options and the same checks as for a signed kit. `KIT-OK`
here means that the copy matched the checksum you brought and unpacked
plain.
After `sha256sum -c` that copy is the archive whose checksum you were given,
`install.py` included, and that is all that is authenticated. Whether that
archive holds the maintainer's kernel rests on who gave you the checksum.
`--expect-version` here compares the version `KIT_INFO` states, which is a
claim of the kit.

### What the installer does

`install.py` and `scripts/offline_kit_install.py` are the same file. It takes
`--kit DIR` (by default the directory it is in), `--venv DIR` (required),
`--expect-version X.Y.Z`, `--key FILE`, `--release-script FILE`,
`--key-fingerprint SHA256:...`, `--require-signature` and
`--unauthenticated-kit-code`. It does these steps in order. Any failure stops
it with status 1 and a message, and nothing is installed:

1. `SHA256SUMS` must list every file of the kit and only those, and every file
   must match its line. A link or a special file is refused.
2. `KIT_INFO` must name the version `--expect-version` asks for, and say
   `signed: yes` exactly when the kit holds `release/SHA256SUMS.sig`.
3. `KIT_INFO` must match this machine in Python version (major and minor),
   implementation, free-threaded flag, machine, system and C library family.
   A kit built with glibc needs that glibc version or a newer one here. Where
   the C library of either machine could not be determined, the output says
   that it was not compared.
4. `requirements.txt` must hold only comments, `name==version` pins and their
   `--hash=sha256:` lines: no option such as `--find-links` or `--index-url`,
   no `-r` or `-e`, no URL, no extra. `kernel.txt` must be exactly the pin of
   the kit's kernel wheel. `wheels/` must hold only that wheel and wheels of a
   name and version the lock pins, since pip reads any other file there as a
   page of links.
5. With a signature in the kit and `--key`: the key must not be a file of the
   kit; `--release-script` must name a `release.py` that is not a file of the
   kit, and the installer must itself run from outside the kit; that
   verifier must accept the signature of `release/SHA256SUMS` by that key for
   exactly this version; `wheels/` must hold the signed wheel; and
   `requirements.txt` must be the lock inside the signed source tarball.
   `--key` with no signature in the kit is a refusal. A signature and no
   `--key` is reported, and the checksums are all that was checked, unless
   `--require-signature` is given, as it is in the command above.
   `--unauthenticated-kit-code` lets `--key` run with the kit's own
   `install.py` or `tools/release.py`. The output then says that the signature
   is not authenticated and that the check shows damage, not a substituted
   kit, and `--require-signature` refuses it. `--require-signature` also
   turns a kit without a signature, or a run without `--key`, into a refusal.
6. It makes the directory for the environment, which must not exist, and in
   it a virtual environment, and runs `pip install --isolated --no-index
   --find-links wheels --only-binary=:all: --require-hashes -r
   requirements.txt -r kernel.txt`. With no index, pip can reach no network,
   and with required hashes it installs only a wheel whose hash
   `requirements.txt` or `kernel.txt` pins.
7. It runs `ns-bos --help` and `python -I -m core.kernel --help` from the
   environment and compares the installed version with the kit's.

What step 6 is worth depends on step 5. On the signed path the two pin files
are the signed ones, so a changed wheel is refused by pip even when someone
rebuilt `SHA256SUMS` to match it. In a kit with no signature, or a signed kit
run without `--key`, whoever can rebuild `SHA256SUMS` can rewrite
`requirements.txt` and `kernel.txt` too, and pip then installs the changed
wheel.

The directory is made in one step that fails when the path exists, so two
runs given the same `--venv` cannot both use it, and a run never removes a
directory it did not make. When a later step fails, or `SIGTERM` or `SIGINT`
arrives, the directory is removed. When the removal itself fails, the message
names the directory that is left and does not say that nothing was installed,
also when a signal arrived during the removal. Only the first of several
signals stops the run, and a later one does not interrupt the removal. A
signal that arrives once the environment is whole does not undo it: the run
prints its result and ends with status 0.

A run that is killed outright, by `SIGKILL` or a loss of power, removes
nothing, and what it leaves may hold a `bin/ns-bos` that starts. The
installer writes the file `INSTALL-INCOMPLETE` as it makes the directory, with
`SIGTERM` and `SIGINT` held across both, and removes it as its last step, so a
directory that holds that file is not a finished install: when no install is
running, remove it by hand. A kill between making the directory and writing the
file leaves an empty directory, which a later run refuses as well. A later run
on that path says so and stops. The environment is built in place and not
renamed into place, because a virtual environment records its own path in its
scripts.

## After the install

The install makes no key. The first start of the kernel makes them, in
`sovereign/keys/` of the data directory: `master.key` on the `file`
provider, and on the `tpm2` and `passphrase` providers a keystore with its
key-encryption key sealed to the TPM or derived from a passphrase
(`docs/KEY_PROVIDERS.md`). Enrolling operators (`keys pin-operator`),
pinning a model signer (`models pin`) and sponsoring agents (`agents
sponsor`) before the first start is supported: none of them makes a key,
and a `tpm2` store enrolled this way still starts on a keystore. Run `keys
export-recovery` after the first start and keep the bundle off the machine.

## What it does not cover

- The target must match the machine that built the kit in Python minor
  version, implementation (CPython, PyPy), free-threaded flag, machine
  (`x86_64`, `aarch64`), system (Linux) and C library family (glibc, musl),
  and its glibc must be the build machine's version or newer. A kit built on
  Python 3.13 does not install on 3.12, and a kit built on glibc 2.41 is
  refused on glibc 2.36 even when every wheel in it would run there: the
  installer compares the build machine's glibc, not the tags of the wheels.
  The musl version is not compared. Wheels are chosen for the building
  interpreter, and the lock's environment markers are read against it too.
  Build on a machine like the target, for instance a container of the
  target's image. Building for another platform with `pip download
  --platform` is not supported (`KNOWN_LIMITATIONS.md`).
- Python is not in the kit. The target needs Python 3.10 or newer with `venv`.
  The target's Python, its pip and its `tar` are trusted as they are.
- Without a signature, the checksums detect damage in transit and a
  changed file, not a kit rebuilt by someone who can write the medium.
- The signature covers the release files. Dependency wheels are tied to it
  through the lock in the signed tarball and the hashes in it.
- A release.py and a key that travelled on the medium with the kit
  authenticate nothing. The installer refuses a key or a verifier that is a
  file of the kit; it cannot tell where a file outside the kit came from.
- The cloud SDK check is a list of names and the connector check is a file
  name. Neither inspects what a wheel does.
- The installed kernel needs bubblewrap to run agent code (`docs/SANDBOX.md`),
  which this kit does not carry.
- No model is installed.

## How it is tested

`tests/test_offline_kit.py` builds kits from fixture wheels with no network
and checks the contents, the archive bytes and the refusals at every step
above: a tampered wheel, a missing wheel, a wrong checksum, an extra file, a
link, a lock line that is not a pin, a file in `wheels/` that the lock does
not pin, another Python, implementation or C library, an older glibc, another
version than the expected one, a `signed` claim the kit does not bear out, a
wrong key or fingerprint, a key or verifier that is a file of the kit, a
wheel or lock that is not the signed one. None of them leaves an environment.
It follows both procedures above on fixture kits, shows that a verifier
planted in the kit is never run, that an archive member named like the key
does not reach the key, that a rebuilt unsigned kit with a rewritten lock
installs its changed wheel while the signed path refuses it, that a second
run on the same path leaves the first run's directory alone, and that a
failed `ensurepip`, `SIGTERM` and `SIGINT` leave nothing behind. It runs the
signed procedure on a kit whose `install.py`, `tools/release.py` and a file
named `ssh-keygen` each leave a mark when run, with the current directory
first on `PATH`, and finds no mark; on an archive whose `release/` or whose
top directory is a link to the medium, which the check stops; on an
archive that records mode 0777 and another owner for the unpack directory
and holds a set-id file, which leaves nothing set-id, nothing of another
owner and the directory at 700; and with the medium removed after the copy,
which installs. It runs each command in a plain shell as the page gives
it: with the unpack path already there as another user's directory or as a
link, the command prints `STOP`, never `KIT-OK`, and leaves that path
alone; with `$(...)`, backticks, `!` and a double quote in the path of the
medium, set in single quotes as the page shows, it installs and runs none of
them, and with such a version it stops; with a link or a pipe in place of
the archive it stops before reading it; with any line of the installer step
deleted, nothing is installed; with programs named like every tool it uses planted on
the medium, the current directory first on `PATH` and `BASH_ENV` set, none
of them runs; with a space after any `\` of the installer step, nothing is
installed; run as a user who cannot enter all of the directory, the check
fails because `find` fails. It
also sends a second signal while the removal starts, kills a run with
`SIGKILL` and finds `INSTALL-INCOMPLETE`.

`make offline-kit-e2e` (`tests/test_offline_kit_e2e.py`, `NGARI_OFFLINE_KIT=1`)
downloads the real wheels, builds an unsigned kit and a kit of a release signed
with a throwaway key, cuts the network with `unshare --net --map-root-user`,
and runs the commands of both procedures above in that namespace, with the
medium removed once the archive is copied, checking that a connection to an
outside address fails there. In the same namespace it
changes a wheel in each unpacked kit and checks that the installer refuses
it, and it changes the unsigned archive and checks that `sha256sum -c`
refuses it. It needs the network for the download and a machine that allows
the namespace; `NGARI_REQUIRE_NETNS=1`, which the target sets, turns a
refused namespace into a failure. It runs in `make ci` and in the test job on
Python 3.13 (`CI.md`).
