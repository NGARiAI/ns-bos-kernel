"""A test login's values for the tests: a fixed PIN and the verifier it gives,
made once, so that tests that only need a valid login do not derive one."""

PIN = "ABCDEFGHJKMNPQRS"
SALT = "000102030405060708090a0b0c0d0e0f"
PBKDF2 = "e28cdb7e1ecc6ab82a9f93c32d25ca51e159660f6d719d0bc79b4394bf225e56"


def op_value(user="bob", hours=1, reason="a trial"):
    """The value a console.test_login change sets."""
    return {
        "user": user,
        "hours": hours,
        "reason": reason,
        "salt": SALT,
        "iterations": 600000,
        "pbkdf2": PBKDF2,
    }


def stored(change="e" * 16, expires_at="2099-01-01T00:00:00Z", **options):
    """The same login as a version holds it once a change has applied."""
    return {**op_value(**options), "change": change, "expires_at": expires_at}


def back_login(site, user="bob", expires_at="2099-01-01T00:00:00Z", hours=1):
    """A version that holds a test login for user and the keyed entry that
    enables it, as an applied change leaves them. Returns the stored login."""
    import secrets

    login = stored(secrets.token_hex(8), expires_at, user=user, hours=hours)
    site.change(test_login=login)
    site.kernel._changes_audit(
        "console_test_login_enabled",
        "alice",
        user,
        {
            "change": login["change"],
            "expires_at": expires_at,
            "hours": hours,
            "reason": "a trial",
        },
    )
    return login
