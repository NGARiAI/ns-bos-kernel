# CI

Every check is a Makefile target, and `.github/workflows/ci.yml` calls those
same targets, so a check cannot pass locally and fail in CI for a different
reason. `make help` lists the targets.

## Local use

    make check    lint and tests, the fast loop
    make ci       the CI checks on this machine's Python (needs bubblewrap
                  and network access)

CI also runs the tests on Python 3.10 to 3.13 and on arm64, and its build job
runs `make build`, which needs a clean tree and so is not part of `make ci`;
`make repro` checks the same wheel.

The first run builds `.venv` from the hash-pinned locks,
`core/kernel/requirements.txt` and `core/kernel/requirements-dev.txt`. CI
installs the same locks itself and passes `PYTHON=python`.

`.venv/bin/pre-commit install` sets up two git hooks. Before each commit:
gitleaks, ruff, ruff format, whitespace, end of file, YAML and large-file
checks. Before each push: `make check`, so a branch with failing lint or tests
does not leave the machine. `git push --no-verify` skips it; CI runs the same
checks either way.

## Jobs

The workflow runs on pushes and pull requests to `master`, `main` and
`develop`, daily at 06:17 UTC, and on demand from Actions > CI > Run workflow.
The daily run turns a new advisory against a pinned dependency into a red run
even when nobody has pushed. Scheduled runs use the default branch, and GitHub
pauses them in a public repository after 60 days without activity; re-enable
the workflow from the Actions tab.

| Job | Targets | Fails on |
|-----|---------|----------|
| lint | `lint`, `lint-shell`, `lint-workflows` | ruff findings or format drift; shellcheck findings in `install.sh`; actionlint or zizmor findings in `.github/workflows` |
| test (py3.10 to py3.13) | `cov`, `test-console-fips`, and `ui-check`, `browser`, `crash-points`, `zero-egress`, `offline-kit-e2e` and `test-root` on py3.13 | a failing test; coverage under `COV_FLOOR` (92); a committed console web UI that is not what its sources build; a console browser test that cannot run or fails; an SBOM that disagrees with the runtime lock; unusable bubblewrap, software TPM or SoftHSM; a key command that, stopped at one of its durable steps, leaves a store that does not start; a kernel that holds a socket off the machine or cannot run with no network |
| test (py3.12, arm64) | `cov` | the same as test, on an `ubuntu-24.04-arm` runner. Skipped on a private repository, where arm runners are not free; `ci-ok` accepts the skip |
| security | `bandit`, `sbom-check`, `audit` | bandit findings of medium severity or higher; a runtime lock entry without a pin or hash; a known vulnerability in either lock |
| build | `repro`, `build`, `smoke` | two builds of the wheel that differ; files in the wheel outside `core/kernel`; a wheel that does not install or start |
| ci-ok | none | any job above not succeeding |

`ci-ok` runs even when other jobs fail or skip. It is the one check to require
in branch protection. The build job keeps its output as the `ci-dist` artifact
for 14 days, and the release workflow compares its own wheel against it.

`test-root` runs the test files that hold tests which skip unless they run as
root (they make cgroups, set the append-only flag, or make other users' files
and processes), because the other steps run as the runner's user. It runs
under `sudo` as the last step of the job, so nothing after it meets a file of
root's, and refuses to run unless it is root.

On a four-core machine `make cov` takes about an hour and `crash-points`
about twenty minutes. The test job may run for 180 minutes, since its py3.13
leg runs both, then the browser tests, `zero-egress`, `offline-kit-e2e`,
`ui-check` and `test-root` (about fifteen minutes), after installing its
packages; the arm64 job, which runs `cov` alone on a runner of unmeasured
speed, may run for 150.

## Offline kit

`make offline-kit` (`scripts/offline_kit.py`) builds the kit that installs the
kernel with no network (`docs/OFFLINE_INSTALL.md`). The ordinary suite tests
the assembly, the checksums and every refusal of its installer with fixture
wheels, so it needs no network. `make offline-kit-e2e` downloads the real
wheels, builds an unsigned kit and a signed one, and runs both documented
procedures, and a changed wheel in each kit, inside `unshare --net
--map-root-user` with the network cut. It sets
`NGARI_OFFLINE_KIT=1` and `NGARI_REQUIRE_NETNS=1`, so a machine that cannot
make the namespace fails. It runs in the test job on py3.13 and in `make ci`;
building the kit needs the network, installing it does not.

Seven cases in `tests/test_offline_kit.py` change the owner of files and run
a check as another user, so they need real root. They are skipped, with the
reason "needs real root", wherever the suite runs as another user, which
includes every step of the workflow but `test-root`, and inside
`unshare --map-root-user`, where only one user exists.
`pytest -rs tests/test_offline_kit.py` lists them. `make test-root` runs that
file as root.

Six cases in `tests/test_api_service.py` run a kernel as another user and
connect to its API service, give a file to another user, or check a data
directory as another user, so they need real root in the same way and are
skipped with the same reason.
`pytest -rs tests/test_api_service.py` lists them. They are the only tests
of the service in which the operating system gives a peer's uid that is not
the suite's own; the others give the service a peer's credentials in place
of the operating system (`docs/API_SERVICE.md`). `make test-root` runs
that file as root too.

## Zero egress

`make zero-egress` (`scripts/zero_egress.py`) runs the kernel on the machine's
network, reading its sockets from `/proc` for any that listen, are UDP or point
off the machine, and then in a network namespace with no interface but
loopback, where it must start, run and stop cleanly and a control connection
to an outside address must fail (`docs/AIR_GAP.md`). It takes about ten
seconds. `make ci` runs it, with `--require-namespace`, so a machine that
cannot make the namespace fails; so does the py3.13 test job, which sets the
AppArmor sysctl for user namespaces.

## Walkthrough

`make walkthrough` (`scripts/walkthrough.py`, `docs/WALKTHROUGH.md`) runs the
kernel's whole story on one machine: a software TPM store, a SoftHSM card,
signed agents, the gateway against a fake engine, agent code in bubblewrap, a
runaway trip and its release, the audit log and its export, posture and the
pilot checklist's offline commands. It takes about 40 seconds and is not
part of `make ci`: `tests/test_walkthrough.py` runs the same steps inside
`make test`, so every test job runs it with the software TPM, SoftHSM and
bubblewrap it requires.

## Crash points

`make crash-points` runs each key command (first start, rotation, a change of
the key-encryption key, rewrite, retire, restore, export, migration,
accept-keystore, `state rewrite` and the kernel's own rotation, on the
passphrase and tpm2 providers), a record written over and a record deleted,
and the commands that need the operator's card (`agents sponsor`, `agents
suspend`, `records sign`), change `roles.json` (`keys set-roles`) or pin an
operator (`keys pin-operator`), once to
count the
calls that put a file or its name on the disk: `os.replace`, `os.link`,
`os.rename` and `os.fsync`. It then stops the command at each of them in turn,
before and after the call, on a fresh store, and requires the store to start
with every record readable and its audit chain whole, after the command is run
once more where the first start refuses. A record the command changes must read
back as before or after it, and one it deletes as before or gone; an agent's
manifest and suspension, `roles.json`, the operator files and the signatures on
a record must read back whole, and a pinned certificate must have its
operator's name. Each step is then also made to fail as a full disk makes it fail
(`ENOSPC`): the command must refuse with one of the kernel's own errors, and
the store must start in the same way. Last, the command is killed at each step: it runs in a
forked child that leaves through `os._exit` there, so no cleanup runs, and the
store must start, and the command run once more must not be blocked by a file
the killed run left. It takes about twenty minutes, so the
ordinary test run skips it unless `NGARI_CRASH_POINTS=1` is set; `make ci` and
the py3.13 test job run it.

## Sandbox and TPM tests

The isolation tests need bubblewrap and unprivileged user namespaces. The test
job installs bubblewrap and sets `kernel.apparmor_restrict_unprivileged_userns=0`,
which Ubuntu 24.04 turns on by default. `NGARI_REQUIRE_BWRAP=1` makes a missing
or unusable bubblewrap a failure; without it those tests skip. `make
test-sandbox` sets it.

The `tpm2` key provider tests run against a software TPM (`swtpm:` TCTI,
a state manufactured by `swtpm_setup` under the test's tmp directory), never
a hardware chip. `swtpm_setup` allocates the sha256 PCR bank and gives each
state its own seed, which a raw `libtpms:` state file does not. The test job
installs `tpm2-tools`, `libtss2-tcti-swtpm0`, `swtpm` and `swtpm-tools`.
`NGARI_REQUIRE_TPM_SIM=1` makes a missing simulator a failure; without it
those tests skip.

The PIV/CAC operator check tests use a SoftHSM token created in the test's
tmp directory in place of a card. The test job installs `softhsm2` and
`opensc` (for `pkcs11-tool`). `NGARI_REQUIRE_PKCS11_SIM=1` makes a missing
SoftHSM a failure.

## Dependencies

Runtime pins live in `core/kernel/requirements.in` and
`core/kernel/requirements.txt`. To change one, edit the `.in` file, run
`make lock` (needs `uv`) and `make sbom`, and commit the lock changes and the
regenerated SBOM together. The lock is compiled for Python 3.10 and up, so
it also pins what only an older supported Python needs
(`typing-extensions`, below 3.11), and a test checks that for each version. A Dependabot pull
request that bumps a runtime pin fails the test job until `make sbom` is run on
its branch.

Tool pins live in `core/kernel/requirements-dev.in` and
`core/kernel/requirements-dev.txt`. Edit the `.in` file and run `make lock-dev`
(needs `uv`). The dev lock is compiled against the runtime lock, so a tool
update cannot move a runtime pin, and tools never reach the SBOM or the wheel.
`make audit` scans both locks. Both install with the pip a new Python 3.10
environment brings (23.0.1), which is why the dev lock keeps extras in its
package names.

The console process has a lock of its own, `core/console/requirements.in` and
`requirements.txt` (`make lock-console`, needs `uv`), compiled for Python 3.10
and up with `starlette` and `uvicorn` and no extras, so every package in it is
a pure-Python wheel. `make sbom` writes `sbom/ns-bos-console.spdx.json` from it,
`make sbom-check` checks its pins and hashes, and `make audit` scans it in a
run of its own, because it is installed in a venv of its own and may pin a
package at another version than the kernel's lock does. The console tests that
start the process need an interpreter that holds those packages: make a venv
with the system `python3 -m venv`, install the lock into it with
`--require-hashes`, and name it in `NGARI_CONSOLE_PYTHON`. Without it those
tests skip; `NGARI_REQUIRE_CONSOLE_VENV=1` turns the skip into a failure.
`make console-venv` builds `.venv-console` that way (system `python3 -m venv`,
`--require-hashes --only-binary :all:`), `make test` and `make cov` depend on
it and set both variables, and both test jobs set `NGARI_REQUIRE_CONSOLE_VENV`
too, so on every Python of the matrix the console runs under that Python and a
missing venv fails the run. Coverage measures `core/kernel` only: the console
process runs in a child process of the tests, and measuring it would need the
coverage tool and a start-up hook inside the console's venv, which holds the
console lock and nothing else.

`tests/test_python_floor.py` imports every module under `core/kernel` on the
oldest supported Python (`python_requires` in `core/kernel/setup.py`) and
reports each one that fails. The test job runs the whole suite on each Python;
this test lets a machine whose default Python is newer check the imports on
the oldest one. Name a venv of that Python with the runtime lock installed in
`NGARI_PYTHON_FLOOR`; without it the test skips, `NGARI_REQUIRE_PYTHON_FLOOR=1`
turns the skip into a failure, and an interpreter of another version fails.

`make test-console-fips` runs `tests/test_console_fips.py`, the console under
a FIPS provider, as a step of its own. It needs `OPENSSL_CONF` and
`OPENSSL_MODULES` to name a provider, as in the FIPS-only environment kept for
local runs, and skips (`-rs` prints why) on a runner without one, so CI shows
the step but does not run the console under a provider. `NGARI_REQUIRE_FIPS_ENV=1`
turns that skip into a failure. `make test-console-fips FIPS_ENV=<file>
FIPS_PYTHON=<python>` reads that shell file in a subshell for this target only,
sets the variable, and runs the tests with that interpreter, so the rest of
`make ci` keeps its environment; a landing run uses it with the FIPS-only
environment. `make console-venv` makes `.venv-console` again when the lock is
newer than the venv or when another system `python3` made the venv.

### Browser tests

`docs/CONSOLE_TESTS.md` lists each claim the browser tests show and the test
for it.

`tests/test_console_browser.py` drives the real console with headless Chromium
through Playwright for Python, which is in the dev lock only (never the runtime
or console locks, the SBOMs or the wheel). `make browser` installs the headless
shell (Chrome Headless Shell 159.0.8154.6, revision 1255 of
`chromium-headless-shell`) of the Chromium build that the locked Playwright
pins (the tests launch nothing else) into `PW_BROWSERS` (default `~/.cache/ngari-playwright`, or under
`XDG_CACHE_HOME`; nothing system-wide), checks it with `make browser-verify`,
and runs the file with `NGARI_REQUIRE_BROWSER=1`. `PW_ARGS=--with-deps` also
runs `apt-get install` of the driver's package list for Chromium's OS
libraries, as root or through sudo; the test job does that, on py3.13 only,
and a runner that cannot start Chromium fails the job.

The Playwright wheel pins the browser by revision only (Chromium and its
headless shell are 1255, Chrome for Testing 159.0.8154.6; ffmpeg is 1013) and its driver checks the
download's length and nothing else.
`PW_SHELL_TREE_SHA256` in the Makefile is one SHA-256 over every file of the
installed headless shell tree (287 files, sorted by path in byte order, each
as its `sha256sum` line), because Chromium maps more than its main program
(the GPU libraries, the V8 snapshot, the ICU data, the `.pak` files);
`PW_FFMPEG_SHA256` is the SHA-256 of the ffmpeg program, the only file its zip
holds besides a licence. Both were recorded on the first download from
`cdn.playwright.dev` and were the same for a fresh install and a plain unzip of
the CDN zip, so they are pinned on first use, not against a publisher's list.
The zips were `77a6442fd3c8acd3bef9e1067fc26f5ef464277d22f0e8cb58dc3e4077a3e458`
(`chrome-headless-shell-linux64.zip`) and
`ee986434d158f74fb5d9c5ff1092026ceedb63f324fe90b5be89460926b7b679`
(`ffmpeg-linux.zip`). `make browser-verify` names the two revision
directories, so another installed revision cannot stand in, reads the
`browsers.json` of the installed Playwright and fails if its revisions differ
from the recorded ones, and fails on a hash mismatch. It checks x86_64 only: on another machine it fails unless
`PW_UNVERIFIED=1` is set, which also skips the hash test, so `make browser
PW_UNVERIFIED=1` runs the browser tests on such a machine with the files
unchecked. A Playwright update that moves a revision fails the check until the
values are recorded again from a download that has been looked at.
When `PLAYWRIGHT_BROWSERS_PATH` is set, a test compares the Makefile's values
with the installed files; under `NGARI_REQUIRE_BROWSER=1` it fails, not skips,
on a machine with no recorded values.

Without the browser the tests skip, so `make test`, `make cov` and `make ci`
run on a machine that has none. The headless shell is a download of about
125 MiB, so `make ci` does not fetch it. A run that should include the tests (a
landing run) installs once with `make browser`, then runs `make ci` with
`PLAYWRIGHT_BROWSERS_PATH` set to that directory and `NGARI_REQUIRE_BROWSER=1`;
the tests then run inside `cov`, and a missing or unusable browser fails the
run. On a machine whose OS libraries are not installed, Chromium does not
start; point `LD_LIBRARY_PATH` at a directory holding unpacked copies of the
libraries it names.

Playwright's sync API marks an event loop as running in the test process for
as long as its driver lives, which would break every later `asyncio.run` in the
same run. The browser fixture is therefore per module and checks at teardown
that `asyncio.run` works again, and `tests/conftest.py` fails any test outside
the browser module that finds a loop running in its thread.

The lock holds a Playwright release at least 14 days old, like the console
lock: `make lock-dev` passes `--exclude-newer` for the day 14 days back, as
`make lock-console` does.

### Console web UI

The console's pages are TypeScript and React (React Aria Components for
behaviour, Tailwind compiled at build time, Vite) in `ui/console`. The build
writes `index.html`, `index-test.html`, hashed files under `assets/` and
`asset-manifest.json` into `packaging/console-ui`, the directory the console
reads. `make ui` runs `npm ci --ignore-scripts` and the build; Node is not part of the Python
checks, so put it on `PATH` first (and set `npm_config_cache` to a directory of
your choice).

**The built files are committed.** The console and its browser tests need them
and run on machines that have no Node, and the manifest's SHA-256 is what the
AI-BOM reports, so the bytes in the repository are the bytes that ship. What
keeps the commit honest is the build: it is repeatable (no timestamp, no path
and no random value enters it; file names carry a hash of their content), and
`make ui-check` builds into `build/ui-check` (a fixed directory, emptied
through Python before and after) and compares it with `packaging/console-ui`
byte for byte. It fails with a message that names `make ui` when `node` or
`npm` is missing or Node is older than 22. `tests/test_console_ui_build.py`
does the same in Python: it builds twice and compares both with the committed
files. It skips where Node or `ui/console/node_modules` is missing, and
`NGARI_REQUIRE_NODE=1` turns that skip into a failure; so does the axe-core
accessibility check of the browser tests, which reads axe-core from
`ui/console/node_modules`. A change under `ui/console` is committed together
with the rebuilt `packaging/console-ui`. `make ci` runs `make ui-check` and
sets `NGARI_REQUIRE_NODE=1`. The workflow's `test (py3.13)` job sets up Node 22
(`actions/setup-node`, pinned by commit), runs `make ui-check`, the build tests
and the browser tests with `NGARI_REQUIRE_NODE=1`.

**The lock.** `ui/console/package-lock.json` pins every package, with a SHA-512
integrity value, from the public registry over https; `package.json` names
exact versions only (`save-exact`), and `.npmrc` sets `ignore-scripts=true`
(the Makefile passes `--ignore-scripts` as well), so no package runs an install
script. Every version is at least 14 days old when
it is locked: install with `npm install --before <day 14 days back>` and commit
`package.json` and the lock together. Six optional packages of Tailwind's
WebAssembly fallback sit inside their parent's tarball (`inBundle`) and carry
no value of their own; the parent's covers them. `scripts/sbom.py --npm-lock`
checks the lock (`make sbom-check`) and writes `sbom/ns-bos-console-ui.spdx.json`
from the packages that ship and the font files (`make sbom`). Tailwind CSS
(MIT) is a development package whose base rules are in the built stylesheet, so
it is listed as shipped (`BUILD_TIME_SHIPPED` in `scripts/sbom.py` and in
`vite.config.ts`) and its licence is in `THIRD-PARTY-NOTICES.txt`; the plugin
that runs it at build time is not. `make ui-audit`
runs `npm audit` (network); `.npmrc` sets `audit=false` so that `npm ci` does not
reach for the advisory service.

**What the page may do.** The built shells hold no inline script and no inline
style. Vite's inline module-preload helper is off, the font files are never
inlined (`assetsInlineLimit: 0`), and the one classic script, which sets the
colour theme before the first paint, is a file under `assets/`. React Aria adds
two `<style>` elements while it runs (a touch rule and, on iOS, a scroll rule),
which the page's policy refuses; `vite.config.ts` removes those two lines when
it builds, fails the build if either is not found exactly once or its file is
never loaded, and `styles.css` holds the one rule that matters. A bundle test
checks that no `head.prepend(` remains. The browser tests record no policy violation
on any page. A source test refuses `innerHTML` and the other ways to turn text
into markup or code, `<style` in a source file, any storage but the theme, a
`style` attribute set from a component and a raw bidirectional or invisible
formatting character. A bundle test allows the uses React DOM itself has of
`innerHTML` (named in the test, with their counts) and refuses the rest, and
refuses `eval` and `new Function`.

**Fonts.** Atkinson Hyperlegible Next and Atkinson Hyperlegible Mono, as
variable woff2 files on one weight axis, unmodified from the publisher's
repositories at the commits named in `ui/console/src/fonts/SOURCES.txt`, which
also holds each file's SHA-256. The licence texts (SIL Open Font License 1.1)
sit beside them, and a test compares the files with the recorded digests. The
build writes `assets/THIRD-PARTY-NOTICES.txt`, the licence text of each
package that ships and both typeface licences, and lists it in the manifest; a
test checks that every package of the UI SBOM has its licence in it.

**Accessibility.** The browser tests run axe-core (the lock pins it; the tests
read it from `ui/console/node_modules`, so they need `make ui` first and skip
without it unless `NGARI_REQUIRE_NODE=1`) on each page, the consent screen
and the page list, in the light and the dark colour scheme, in desktop
Chromium, at the WCAG 2.2 A and AA tags.

### Audit coverage by Python version

`pip-audit -r` skips a lock line whose marker does not match the Python that
runs it, so a line marked `python_full_version < '3.11'` is not audited by a
run on Python 3.11 or newer. The `audit` step in CI runs on Python 3.12. A run
of `make audit` on Python 3.10 audits those lines.

`filelock` is a tool dependency of the dev lock (`cachecontrol`,
`python-discovery` and `virtualenv` pull it in). It is not in the runtime lock,
the wheel or the SBOM. The dev lock pins `filelock` 4.3.0 for Python 3.11 and
newer. Every `filelock` release after 4.1.0 needs Python 3.11 or newer, so the
dev lock keeps 4.1.0 for Python 3.10. That version has known advisories fixed
only in releases that need Python 3.11 or newer, and `make audit` on
Python 3.10 lists them.

## Workflow checks

`make lint-workflows` runs actionlint and zizmor over `.github/workflows`.
actionlint is downloaded to `.tools/` and checked against a pinned sha256
(Linux only). zizmor runs offline locally and online in CI. Third-party actions
are pinned to a full commit SHA with the tag in a trailing comment; keep that
form when editing a `uses:` line.

## CodeQL

`.github/workflows/codeql.yml` analyses the Python code and the workflow files
on pushes and pull requests to `master` and `main`, and on Wednesdays at 05:41
UTC. Results appear under Security > Code scanning. The job skips itself in a
private repository, where code scanning needs GitHub Code Security. It is not
part of `ci-ok`. It leaves out `.semgrep`, whose cases are code the rules must
report, and `tests`, which make weak keys, open file modes and old TLS versions
to show that the kernel refuses them; the kernel's own code is analysed whole.

## Semgrep

`.semgrep/kernel.yml` holds rules of the project's own. Each holds the code
to a statement made elsewhere:

| Rule | Refuses |
|------|---------|
| `no-shell` | A command run through a shell |
| `no-code-from-data` | `eval`, `exec` and `compile` outside the sandbox |
| `approved-hashes-only` | MD5, SHA-1 and BLAKE2 |
| `approved-ciphers-only` | Ciphers, modes and key agreements outside `docs/FIPS.md` |
| `scrypt-only-for-old-recovery-bundles` | scrypt and Argon2 outside the code that opens version 1 recovery bundles |
| `no-random-module` | The `random` module |
| `no-unsafe-loading` | pickle, marshal, shelve and YAML loaded without the safe loader |
| `tls-checks-stay-on` | Turning off certificate or host name checks |
| `no-predictable-temporary-name` | `tempfile.mktemp` |
| `no-chmod-open-to-everyone` | A `chmod` that lets every user write |
| `no-secret-in-a-log-line` | A key, passphrase or PIN passed to a logging call or `print` |

`.semgrep/kernel.py` holds cases for every rule: lines a rule must report
and lines it must not. `make semgrep` checks the rules against those cases
and then scans `core/kernel` and `scripts`. It uses a semgrep you installed
(`SEMGREP=path` names one), with metrics and the version check off, and
needs no network. One line in the kernel is exempt by a `nosemgrep`
comment: the FIPS probe asks for MD5 to see the library refuse it.

`make semgrep` is not a CI job and the engine is not in the locks. Checked
on 2026-11-20 against semgrep 1.186.0:

- The rule sets Semgrep publishes may be used and not distributed (Semgrep
  Rules License v1.0). They cannot be kept in this repository, and fetched
  at run time they would be rules no commit pins.
- The engine installs 74 other packages and pins two of them, `mcp` and
  `opentelemetry-api`, at versions in which pip-audit reports known
  vulnerabilities. The security job fails on a known vulnerability in a
  lock, and no lock here carries one.

Until that changes, the rules are run by hand, in an environment of their
own. bandit and CodeQL run on every push.

## Scorecard

`.github/workflows/scorecard.yml` runs the OpenSSF Scorecard checks on the
repository's own practices (pinned actions, token permissions, branch
protection, signed releases and others) on pushes to `master` and `main`, when
branch protection changes, and on Mondays at 06:17 UTC. Results go to the
Security tab under Code scanning and, with `publish_results`, to the public
Scorecard API and badge. The job skips itself in a private repository, so it does nothing until
the repository is public. It is not part of `ci-ok`.

## Repository settings

Set these once, as an admin:

- `master`: require a pull request, require review from Code Owners
  (`.github/CODEOWNERS`), require the `ci-ok` status check, and block force
  pushes and deletion.
- Tags matching `v*`: restrict creation, update and deletion to maintainers.
  Pushing a tag publishes a release, so tag access is release access.
- Actions: enable them on the repository, and on any fork that should run CI.
  Every action in use is GitHub-owned (`actions/*`, `github/codeql-action`)
  except `ossf/scorecard-action`, so allowed actions can be limited to those
  created by GitHub plus `ossf/scorecard-action@*`.
