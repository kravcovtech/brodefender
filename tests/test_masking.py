"""Stage 1.4: no secret survives masking; ordinary text survives untouched."""

from __future__ import annotations

import pytest

from brodefender.masking import Masker, SecretLeakError

# (fixture text, secret value that must disappear). Values are synthetic test strings.
SECRETS: list[tuple[str, str]] = [
    ("DB_PASSWORD=Sup3rS3cretPassw0rd!", "Sup3rS3cretPassw0rd!"),
    ('DB_PASSWORD="quoted pass with spaces"', "quoted pass with spaces"),
    (
        "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY12",
        "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY12",
    ),
    ("aws_access_key_id = AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    (
        "APP_KEY=base64:2fl+Ktvkfl+Fuz4Qp/A75G2RTiWVA/ZoKZvp6fiiM10=",
        "2fl+Ktvkfl+Fuz4Qp/A75G2RTiWVA/ZoKZvp6fiiM10=",
    ),
    ("define( 'DB_PASSWORD', 'wp-db-pass-123' );", "wp-db-pass-123"),
    ("define('AUTH_KEY', 'k3y-with-$pecial|chars');", "k3y-with-$pecial|chars"),
    ("'password' => 'bitrix_db_pw',", "bitrix_db_pw"),
    ('{"client_secret": "json-client-secret-value"}', "json-client-secret-value"),
    ("password: yaml_password_value", "yaml_password_value"),
    ("mysql -u app -pMyPw0rdX db", "MyPw0rdX"),
    ("--password=cli-long-option-pw", "cli-long-option-pw"),
    ("DATABASE_URL=postgres://app:pg-url-pass@db.internal:5432/app", "pg-url-pass"),
    ("remote = ftp://deploy:ftp-pass-42@ftp.example.test/www", "ftp-pass-42"),
    ("Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345", "abcdefghijklmnopqrstuvwxyz012345"),
    ("token " + "ghp_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789", "ghp_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"),
    ("glpat" + "-ABCDEFGHIJ0123456789xy", "glpat" + "-ABCDEFGHIJ0123456789xy"),
    ("xoxb" + "-123456789012-abcdefghijkl", "xoxb" + "-123456789012-abcdefghijkl"),
    ("STRIPE=" + "sk_" + "live_" + "51HabcdefGHIJKLMNOPqrstu", "sk_" + "live_" + "51HabcdefGHIJKLMNOPqrstu"),
    ("key " + "sk-ant-" + "api03-AbCdEfGhIjKlMnOpQrStUvWx", "sk-ant-" + "api03-AbCdEfGhIjKlMnOpQrStUvWx"),
    ("OPENAI " + "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz012", "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz012"),
    ("maps " + "AIza" + "SyA1234567890abcdefghijklmnopqrstuv", "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"),
    (
        "bot " + "1234567890:" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawQ",
        "1234567890:" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawQ",
    ),
    (
        "jwt " + "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    ),
    (
        "SG." + "abcdefghijklmnopqrst." + "ABCDEFGHIJKLMNOPQRSTUV",
        "SG." + "abcdefghijklmnopqrst." + "ABCDEFGHIJKLMNOPQRSTUV",
    ),
    (
        "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAE\nAAAA\n"
        "-----END " + "OPENSSH PRIVATE KEY-----",
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAE",
    ),
    ("requirepass redis-required-pass", None),  # not key=value; covered via known-value layer below
]

NOT_SECRETS = [
    "find /var/www/site -printf '%m %u:%g %P' -prune -perm 644 -path x -print0",  # find options, not -pSECRET
    "PASSWORD_MIN_LENGTH=8",
    "DB_PASSWORD=",
    "DB_PASSWORD=${DB_PASSWORD}",
    "API_KEY=$API_KEY",
    "session.cookie_secure = On",
    "listen 443 ssl; server_name example.test;",
    "https://example.test/path?x=1",
    "TOKEN_TTL=3600",
]


@pytest.mark.parametrize(("text", "secret"), [s for s in SECRETS if s[1]])
def test_pattern_masks_secret(text: str, secret: str) -> None:
    out = Masker().mask_text(text)
    assert secret not in out, out
    assert "«" in out


def test_long_secret_keeps_prefix_short_one_does_not() -> None:
    m = Masker()
    long_out = m.mask_text("DB_PASSWORD=Sup3rS3cretPassw0rd!")
    assert "Sup3…«secret, 20 симв.»" in long_out
    short_out = m.mask_text("DB_PASSWORD=short1pw")
    assert "short" not in short_out
    assert "«secret, 8 симв.»" in short_out


@pytest.mark.parametrize("text", NOT_SECRETS)
def test_ordinary_text_untouched(text: str) -> None:
    assert Masker().mask_text(text) == text


def test_known_value_masked_in_any_context() -> None:
    m = Masker()
    m.add_secret("redis-required-pass", "redis_password")
    m.add_secret("pw", "too_short_ignored")
    out = m.mask_text("requirepass redis-required-pass\ncmd: echo redis-required-pass | nc")
    assert "redis-required-pass" not in out
    assert out.count("«redis_password, 19 симв.»") == 2
    assert m.known_count == 1


def test_known_value_longest_first() -> None:
    m = Masker()
    m.add_secret("abc123", "a")
    m.add_secret("abc123-longer-secret", "b")
    out = m.mask_text("x abc123-longer-secret y abc123")
    assert "abc123" not in out


def test_mask_obj_recurses() -> None:
    m = Masker()
    m.add_secret("nested-secret-value", "db")
    doc = {"a": ["nested-secret-value", {"b": ("DB_PASSWORD=another-one-x",)}], "n": 5}
    out = m.mask_obj(doc)
    flat = repr(out)
    assert "nested-secret-value" not in flat
    assert "another-one-x" not in flat
    assert out["n"] == 5


def test_assert_clean_fails_closed() -> None:
    m = Masker()
    m.add_secret("leaky-secret-value", "db")
    m.assert_clean(m.mask_text("ok leaky-secret-value"), "report.md")
    with pytest.raises(SecretLeakError, match=r"report\.md"):
        m.assert_clean("raw leaky-secret-value", "report.md")


def test_whole_fixture_file_is_clean() -> None:
    """Acceptance (plan 1.4): grep for every value in the masked fixture finds nothing."""
    m = Masker()
    fixture = "\n".join(t for t, _ in SECRETS)
    m.add_secret("redis-required-pass", "redis_password")
    out = m.mask_text(fixture)
    for _, secret in SECRETS:
        if secret:
            assert secret not in out
    assert "redis-required-pass" not in out
    assert len([s for s in SECRETS if s[1]]) >= 20
