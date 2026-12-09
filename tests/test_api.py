import sqlite3
import time
import pytest

from app import create_app


@pytest.fixture()
def app(tmp_path):
    db_file = tmp_path / "test.db"
    application = create_app(
        {
            "TESTING": True,
            "DATABASE": str(db_file),
            "JWT_SECRET_KEY": "unit-test-ephemeral-key-not-for-prod-32bytes",
            "JWT_EXP_SECONDS": 60,
            "BCRYPT_ROUNDS": 4,
        }
    )
    return application


@pytest.fixture()
def client(app):
    return app.test_client()


def register_and_login(client, username="alice", password="StrongPassword123!"):
    reg = client.post(
        "/auth/register",
        json={"username": username, "password": password},
    )
    assert reg.status_code == 201
    resp = client.post(
        "/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200
    return resp.get_json()["access_token"]


def test_health_and_security_headers(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in resp.headers["Content-Security-Policy"]


def test_password_is_hashed_with_bcrypt(app, client):
    raw_password = "MySecretPassword99!"
    resp = client.post(
        "/auth/register",
        json={"username": "bob", "password": raw_password},
    )
    assert resp.status_code == 201

    conn = sqlite3.connect(app.config["DATABASE"])
    row = conn.execute(
        "SELECT password_hash FROM users WHERE username = ?",
        ("bob",),
    ).fetchone()
    conn.close()

    assert row is not None
    stored_hash = row[0]
    assert stored_hash != raw_password
    assert stored_hash.startswith("$2b$")


def test_protected_endpoint_rejects_unauthenticated_requests(client):
    assert client.get("/api/data").status_code == 401
    assert client.post("/api/data", json={"title": "t", "content": "c"}).status_code == 401
    resp = client.get("/api/data", headers={"Authorization": "Bearer invalid.jwt.token"})
    assert resp.status_code == 401


def test_expired_token_is_rejected(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "DATABASE": str(tmp_path / "exp.db"),
            "JWT_SECRET_KEY": "unit-test-ephemeral-key-not-for-prod-32bytes",
            "JWT_EXP_SECONDS": 1,
            "BCRYPT_ROUNDS": 4,
        }
    )
    client = app.test_client()
    token = register_and_login(client, "charlie", "ValidPass123!")
    time.sleep(2)
    resp = client.get("/api/data", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401
    assert resp.get_json()["error"] == "Token has expired"


def test_sqli_input_in_login_is_safely_rejected(client):
    register_and_login(client, "admin_user", "CorrectPass123!")
    resp = client.post(
        "/auth/login",
        json={"username": "admin_user' OR '1'='1", "password": "wrong"},
    )
    assert resp.status_code == 401
    assert resp.get_json()["error"] == "Invalid credentials"


def test_xss_characters_are_escaped_in_api_responses(client):
    token = register_and_login(client, "dana", "SafePass123!")
    headers = {"Authorization": f"Bearer {token}"}

    raw_title = "<b>Note</b>"
    raw_content = "<script>alert('xss')</script>"
    created = client.post(
        "/api/data",
        headers=headers,
        json={"title": raw_title, "content": raw_content},
    )
    assert created.status_code == 201
    created_json = created.get_json()
    assert "<script>" not in created_json["content"]
    assert "&lt;script&gt;" in created_json["content"]
    assert created_json["title"] == "&lt;b&gt;Note&lt;/b&gt;"

    listed = client.get("/api/data", headers=headers)
    assert listed.status_code == 200
    items = listed.get_json()["items"]
    assert len(items) == 1
    assert items[0]["content"] == "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"


def test_user_data_isolation(client):
    token_a = register_and_login(client, "user_a", "PassUserA123!")
    token_b = register_and_login(client, "user_b", "PassUserB123!")

    client.post(
        "/api/data",
        headers={"Authorization": f"Bearer {token_a}"},
        json={"title": "Private A", "content": "Only for A"},
    )

    resp_b = client.get("/api/data", headers={"Authorization": f"Bearer {token_b}"})
    assert resp_b.status_code == 200
    assert resp_b.get_json()["count"] == 0
