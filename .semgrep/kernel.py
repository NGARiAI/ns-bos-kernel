"""Cases for the rules in kernel.yml, checked by `semgrep test`. A line
marked ruleid must be reported by that rule and a line marked ok must not.
Nothing here is imported or run."""

import asyncio
import hashlib
import hmac
import logging
import marshal
import os
import pickle
import random
import secrets
import shelve
import ssl
import subprocess
import tempfile
from pathlib import Path

import requests
import urllib3
import yaml
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

logger = logging.getLogger(__name__)


def shell(name, argv):
    # ruleid: no-shell
    subprocess.run(f"ls {name}", shell=True, check=False)
    # ruleid: no-shell
    subprocess.Popen(name, shell=True)
    # ruleid: no-shell
    os.system("true")
    # ruleid: no-shell
    os.popen("true")
    # ruleid: no-shell
    subprocess.getoutput("true")
    # ruleid: no-shell
    asyncio.create_subprocess_shell("true")
    # ok: no-shell
    subprocess.run(["ls", name], check=False)
    # ok: no-shell
    subprocess.run(argv, shell=False, check=False)


def code(text):
    # ruleid: no-code-from-data
    eval(text)
    # ruleid: no-code-from-data
    exec(text)  # noqa: S102
    # ruleid: no-code-from-data
    compile(text, "<data>", "exec")
    # ok: no-code-from-data
    int(text)


def digests(data, key):
    # ruleid: approved-hashes-only
    hashlib.md5(data)
    # ruleid: approved-hashes-only
    hashlib.sha1(data)
    # ruleid: approved-hashes-only
    hashlib.blake2b(data)
    # ruleid: approved-hashes-only
    hashlib.new("MD5", data)
    # ruleid: approved-hashes-only
    hmac.new(key, data, "sha1")
    # ruleid: approved-hashes-only
    hmac.new(key, data, digestmod="md5")
    # ruleid: approved-hashes-only
    hmac.new(key, data, hashlib.sha1)
    # ruleid: approved-hashes-only
    hashes.Hash(hashes.MD5())
    # ruleid: approved-hashes-only
    hashes.Hash(hashes.SHA1())
    # ok: approved-hashes-only
    hashlib.sha256(data)
    # ok: approved-hashes-only
    hashlib.sha3_256(data)
    # ok: approved-hashes-only
    hashlib.new("sha384", data)
    # ok: approved-hashes-only
    hmac.new(key, data, hashlib.sha256)
    # ok: approved-hashes-only
    hashes.Hash(hashes.SHA256())


def ciphers(key, nonce):
    # ruleid: approved-ciphers-only
    Cipher(algorithms.ChaCha20(key, nonce), None)
    # ruleid: approved-ciphers-only
    Cipher(algorithms.TripleDES(key), modes.CBC(nonce))
    # ruleid: approved-ciphers-only
    Cipher(algorithms.AES(key), modes.ECB())
    # ruleid: approved-ciphers-only
    ChaCha20Poly1305(key)
    # ruleid: approved-ciphers-only
    x25519.X25519PrivateKey.generate()
    # ok: approved-ciphers-only
    Cipher(algorithms.AES(key), modes.CBC(nonce))
    # ok: approved-ciphers-only
    AESGCM(key)
    # ok: approved-ciphers-only
    ec.generate_private_key(ec.SECP256R1())


def derive(passphrase, salt):
    # ruleid: scrypt-only-for-old-recovery-bundles
    hashlib.scrypt(passphrase, salt=salt, n=2**15, r=8, p=1)
    # ruleid: scrypt-only-for-old-recovery-bundles
    Scrypt(salt=salt, length=32, n=2**15, r=8, p=1)
    # ok: scrypt-only-for-old-recovery-bundles
    hashlib.pbkdf2_hmac("sha256", passphrase, salt, 600_000)
    # ok: scrypt-only-for-old-recovery-bundles
    PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000)


def chance(items):
    # ruleid: no-random-module
    random.choice(items)
    # ruleid: no-random-module
    random.randint(0, 9)
    # ok: no-random-module
    secrets.choice(items)
    # ok: no-random-module
    os.urandom(16)


def loading(data, handle):
    # ruleid: no-unsafe-loading
    pickle.loads(data)
    # ruleid: no-unsafe-loading
    pickle.load(handle)
    # ruleid: no-unsafe-loading
    marshal.loads(data)
    # ruleid: no-unsafe-loading
    shelve.open("store")  # noqa: SIM115
    # ruleid: no-unsafe-loading
    yaml.load(data)
    # ruleid: no-unsafe-loading
    yaml.load(data, Loader=yaml.Loader)
    # ruleid: no-unsafe-loading
    yaml.unsafe_load(data)
    # ok: no-unsafe-loading
    yaml.safe_load(data)
    # ok: no-unsafe-loading
    yaml.load(data, Loader=yaml.SafeLoader)


def tls(url, context):
    # ruleid: tls-checks-stay-on
    requests.get(url, verify=False, timeout=5)
    # ruleid: tls-checks-stay-on
    ssl._create_unverified_context()
    # ruleid: tls-checks-stay-on
    context.check_hostname = False
    # ruleid: tls-checks-stay-on
    context.verify_mode = ssl.CERT_NONE
    # ruleid: tls-checks-stay-on
    urllib3.disable_warnings()
    # ok: tls-checks-stay-on
    requests.get(url, timeout=5)
    # ok: tls-checks-stay-on
    ssl.create_default_context()


def files(path: Path, fd):
    # ruleid: no-predictable-temporary-name
    tempfile.mktemp()
    # ok: no-predictable-temporary-name
    tempfile.mkstemp()
    # ruleid: no-chmod-open-to-everyone
    os.chmod(path, 0o777)
    # ruleid: no-chmod-open-to-everyone
    os.chmod(path, 0o666)
    # ruleid: no-chmod-open-to-everyone
    os.fchmod(fd, 0o602)
    # ruleid: no-chmod-open-to-everyone
    path.chmod(0o757)
    # ok: no-chmod-open-to-everyone
    os.chmod(path, 0o600)
    # ok: no-chmod-open-to-everyone
    os.chmod(path, 0o700)
    # ok: no-chmod-open-to-everyone
    path.chmod(0o644)
    # ok: no-chmod-open-to-everyone
    os.fchmod(fd, 0o750)


def logs(master_key, passphrase, pin, record, kek):
    # ruleid: no-secret-in-a-log-line
    logger.info("loaded %s", master_key)
    # ruleid: no-secret-in-a-log-line
    logger.error(f"wrong passphrase {passphrase}")
    # ruleid: no-secret-in-a-log-line
    logging.getLogger("card").warning("pin %s refused", pin)
    # ruleid: no-secret-in-a-log-line
    print("key-encryption key", kek)
    # ruleid: no-secret-in-a-log-line
    logger.debug("passphrase: %s" % passphrase)  # noqa: UP031
    # ruleid: no-secret-in-a-log-line
    logger.info("key is {}".format(master_key.hex()))  # noqa: UP032
    # ok: no-secret-in-a-log-line
    logger.info("stored %s", record)
    # ok: no-secret-in-a-log-line
    logger.info("the passphrase was refused")
    # ok: no-secret-in-a-log-line
    secrets.compare_digest(master_key, passphrase)
