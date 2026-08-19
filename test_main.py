# test_main.py

from datetime import timedelta

from fastapi.testclient import TestClient

from main import app

from auth import create_access_token


client = TestClient(app)


# =====================================================
# Helper
# =====================================================

def get_token(username: str, role: str):

    return create_access_token(
        username=username,
        role=role
    )


# =====================================================
# TEST 1
# Token không hợp lệ
# Expected: 401
# =====================================================

def test_invalid_token():

    response = client.get(
        "/exams",
        headers={
            "Authorization": "Bearer abc.xyz.invalid"
        }
    )

    assert response.status_code == 401


# =====================================================
# TEST 2
# Token hết hạn
# Expected: 401
# =====================================================

def test_expired_token():

    token = create_access_token(
        username="student01",
        role="user",
        expires_delta=timedelta(seconds=-1)
    )

    response = client.get(
        "/exams",
        headers={
            "Authorization": f"Bearer {token}"
        }
    )

    assert response.status_code == 401


# =====================================================
# TEST 3
# User truy cập endpoint Admin
# Expected: 403
# =====================================================

def test_user_cannot_create_exam():

    token = get_token(
        username="student01",
        role="user"
    )

    response = client.post(
        "/admin/exams",
        headers={
            "Authorization": f"Bearer {token}"
        },
        json={
            "name": "Database"
        }
    )

    assert response.status_code == 403


# =====================================================
# TEST 4
# Admin truy cập endpoint Admin
# Expected: 200
# =====================================================

def test_admin_can_create_exam():

    token = get_token(
        username="admin01",
        role="admin"
    )

    response = client.post(
        "/admin/exams",
        headers={
            "Authorization": f"Bearer {token}"
        },
        json={
            "name": "Security"
        }
    )

    assert response.status_code == 200


# =====================================================
# TEST 5
# User xem dữ liệu của chính mình
# Expected: 200
# =====================================================

def test_user_can_view_own_results():

    token = get_token(
        username="student01",
        role="user"
    )

    response = client.get(
        "/users/student01/results",
        headers={
            "Authorization": f"Bearer {token}"
        }
    )

    assert response.status_code == 200

    data = response.json()

    assert data["username"] == "student01"


# =====================================================
# TEST 6
# User cố xem dữ liệu của người khác
# Expected: 403
# =====================================================

def test_user_cannot_view_other_user_results():

    token = get_token(
        username="student01",
        role="user"
    )

    response = client.get(
        "/users/student02/results",
        headers={
            "Authorization": f"Bearer {token}"
        }
    )

    assert response.status_code == 403


# =====================================================
# TEST 7
# OPTIONS /admin/exams
# Không cần JWT
# =====================================================

def test_cors_preflight():

    response = client.options(
        "/admin/exams",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST"
        }
    )

    assert response.status_code == 200


# =====================================================
# TEST 8
# Endpoint public /health
# Không cần JWT
# =====================================================

def test_health_public():

    response = client.get("/health")

    assert response.status_code == 200

    assert response.json()["status"] == "OK"


# =====================================================
# TEST 9
# Admin xem kết quả của user khác
# =====================================================

def test_admin_can_view_other_user_results():

    token = get_token(
        username="admin01",
        role="admin"
    )

    response = client.get(
        "/users/student02/results",
        headers={
            "Authorization": f"Bearer {token}"
        }
    )

    assert response.status_code == 200


# =====================================================
# TEST 10
# Kiểm tra path parameter
#
# /admin/exams/10/lock
#
# Middleware phải nhận diện đúng route.
# =====================================================

def test_admin_lock_exam_with_path_parameter():

    token = get_token(
        username="admin01",
        role="admin"
    )

    response = client.patch(
        "/admin/exams/1/lock",
        headers={
            "Authorization": f"Bearer {token}"
        }
    )

    assert response.status_code == 200


# =====================================================
# TEST 11
# User không được lock exam
# =====================================================

def test_user_cannot_lock_exam():

    token = get_token(
        username="student01",
        role="user"
    )

    response = client.patch(
        "/admin/exams/1/lock",
        headers={
            "Authorization": f"Bearer {token}"
        }
    )

    assert response.status_code == 403


# =====================================================
# TEST 12
# User truy cập /exams
# =====================================================

def test_user_can_view_exams():

    token = get_token(
        username="student01",
        role="user"
    )

    response = client.get(
        "/exams",
        headers={
            "Authorization": f"Bearer {token}"
        }
    )

    assert response.status_code == 200