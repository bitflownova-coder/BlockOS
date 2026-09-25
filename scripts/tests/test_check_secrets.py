from check_secrets import scan_text

FAKE_KEY = "private_key = 0x" + "ab" * 32


def test_detects_fake_private_key() -> None:
    assert scan_text("src/config.py", FAKE_KEY) == ["src/config.py:1: hex-private-key"]


def test_detects_real_looking_jwt_secret_but_not_placeholder() -> None:
    assert scan_text("x.txt", "BLOCKOS_JWT_SECRET=CHANGE_ME_generated_by_bootstrap_dev") == []
    fake = "BLOCKOS_JWT_SECRET=" + "Zq8xY1vB3nM5kL7jH9gF2dS4aP6oI0uT"  # split so the repo scan never sees it
    assert scan_text("x.txt", fake) == ["x.txt:1: jwt-secret-value"]
    assert scan_text("x.py", 'f"BLOCKOS_JWT_SECRET={secrets.token_urlsafe(48)}"') == []


def test_db_password_in_url() -> None:
    assert scan_text("a.md", "postgresql+psycopg://blockos:CHANGE_ME@127.0.0.1:5432/blockos_dev") == []
    fake = "postgresql://blockos:" + "hunter2pass@127.0.0.1/db"
    assert scan_text("a.md", fake) == ["a.md:1: db-password-in-url"]


def test_env_file_flagged() -> None:
    assert scan_text(".env", "") == [".env: .env file must never be committed"]
