# middleware.py

import re

from fastapi import Request
from fastapi.responses import JSONResponse

from auth import decode_access_token


# Các endpoint công khai
PUBLIC_ROUTES = {
    ("GET", "/health")
}


# Các route yêu cầu Admin
ADMIN_ROUTES = [
    (re.compile(r"^/admin/exams$"), {"POST"}),
    (re.compile(r"^/admin/exams/\d+/lock$"), {"PATCH"}),
    (re.compile(r"^/admin/exams/\d+$"), {"DELETE"}),
    (re.compile(r"^/admin/results$"), {"GET"}),
]


def is_public_route(method: str, path: str) -> bool:
    return (method, path) in PUBLIC_ROUTES


def get_admin_route(path: str, method: str):
    for pattern, methods in ADMIN_ROUTES:
        if method in methods and pattern.match(path):
            return True

    return False


async def authorization_middleware(request: Request, call_next):

    method = request.method
    path = request.url.path

    # ==================================================
    # BẪY 2:
    # OPTIONS phải được CORS xử lý
    # Không yêu cầu JWT
    # ==================================================

    if method == "OPTIONS":
        return await call_next(request)

    # ==================================================
    # Endpoint public
    # ==================================================

    if is_public_route(method, path):
        return await call_next(request)

    # ==================================================
    # Lấy Authorization Header
    # ==================================================

    authorization = request.headers.get("Authorization")

    if not authorization:
        return JSONResponse(
            status_code=401,
            content={
                "detail": "Chưa đăng nhập"
            }
        )

    if not authorization.startswith("Bearer "):
        return JSONResponse(
            status_code=401,
            content={
                "detail": "Authorization header không hợp lệ"
            }
        )

    token = authorization.split(" ", 1)[1]

    # ==================================================
    # Giải mã JWT
    # ==================================================

    try:
        payload = decode_access_token(token)

    except Exception as exc:

        if hasattr(exc, "status_code"):

            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "detail": exc.detail
                }
            )

        return JSONResponse(
            status_code=401,
            content={
                "detail": "Token không hợp lệ"
            }
        )

    # ==================================================
    # Lưu thông tin user vào request.state
    # ==================================================

    request.state.username = payload["sub"]
    request.state.role = payload["role"]

    # ==================================================
    # BẪY 1:
    # Regex xử lý path parameter
    #
    # /admin/exams/10/lock
    # vẫn match:
    # ^/admin/exams/\d+/lock$
    # ==================================================

    if get_admin_route(path, method):

        role = payload["role"]

        if role != "admin":
            return JSONResponse(
                status_code=403,
                content={
                    "detail": "Bạn không có quyền thực hiện chức năng này"
                }
            )

    return await call_next(request)