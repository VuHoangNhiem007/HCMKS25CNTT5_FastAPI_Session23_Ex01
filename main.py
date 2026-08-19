# main.py

from fastapi import (
    FastAPI,
    Depends,
    HTTPException,
    Request,
    status
)

from fastapi.middleware.cors import CORSMiddleware

from pydantic import BaseModel

from datetime import timedelta

from auth import create_access_token

from data import (
    USERS,
    EXAMS,
    RESULTS
)

from dependencies import (
    get_current_user,
    require_admin
)

from middleware import authorization_middleware


app = FastAPI(
    title="Online Exam RBAC API"
)


# =====================================================
# CORS
# =====================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)


# =====================================================
# Authorization Middleware
# =====================================================

app.middleware("http")(authorization_middleware)


# =====================================================
# Schema
# =====================================================

class LoginRequest(BaseModel):
    username: str


class CreateExamRequest(BaseModel):
    name: str


# =====================================================
# PUBLIC
# =====================================================

@app.get("/health")
def health_check():

    return {
        "status": "OK",
        "message": "Server hoạt động bình thường"
    }


# =====================================================
# LOGIN
# =====================================================

@app.post("/login")
def login(request: LoginRequest):

    user = USERS.get(request.username)

    if not user:

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Tài khoản không tồn tại"
        )

    token = create_access_token(
        username=user["username"],
        role=user["role"]
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "username": user["username"],
        "role": user["role"]
    }


# =====================================================
# USER + ADMIN
# GET /exams
# =====================================================

@app.get("/exams")
def get_exams(
    current_user: dict = Depends(get_current_user)
):

    return {
        "username": current_user["username"],
        "exams": EXAMS
    }


# =====================================================
# USER + ADMIN
# GET /users/me/results
# =====================================================

@app.get("/users/me/results")
def get_my_results(
    current_user: dict = Depends(get_current_user)
):

    username = current_user["username"]

    my_results = [
        result
        for result in RESULTS
        if result["username"] == username
    ]

    return {
        "username": username,
        "results": my_results
    }


# =====================================================
# BẪY 4:
# GET /users/{username}/results
#
# Không được chỉ kiểm tra role.
# Phải kiểm tra ownership.
# =====================================================

@app.get("/users/{username}/results")
def get_user_results(
    username: str,
    current_user: dict = Depends(get_current_user)
):

    # Admin được xem toàn bộ kết quả
    if current_user["role"] == "admin":

        results = [
            result
            for result in RESULTS
            if result["username"] == username
        ]

        return {
            "username": username,
            "results": results
        }

    # User chỉ được xem dữ liệu của chính mình
    if current_user["username"] != username:

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bạn chỉ được xem kết quả của chính mình"
        )

    results = [
        result
        for result in RESULTS
        if result["username"] == username
    ]

    return {
        "username": username,
        "results": results
    }


# =====================================================
# ADMIN
# POST /admin/exams
# =====================================================

@app.post("/admin/exams")
def create_exam(
    request: CreateExamRequest,
    current_user: dict = Depends(require_admin)
):

    new_id = max(
        [exam["id"] for exam in EXAMS],
        default=0
    ) + 1

    new_exam = {
        "id": new_id,
        "name": request.name,
        "locked": False
    }

    EXAMS.append(new_exam)

    return {
        "message": "Tạo ca thi thành công",
        "created_by": current_user["username"],
        "exam": new_exam
    }


# =====================================================
# ADMIN
# PATCH /admin/exams/{exam_id}/lock
# =====================================================

@app.patch("/admin/exams/{exam_id}/lock")
def lock_exam(
    exam_id: int,
    current_user: dict = Depends(require_admin)
):

    for exam in EXAMS:

        if exam["id"] == exam_id:

            if exam["locked"]:

                return {
                    "message": "Ca thi đã được khóa trước đó",
                    "exam": exam
                }

            exam["locked"] = True

            return {
                "message": "Khóa ca thi thành công",
                "locked_by": current_user["username"],
                "exam": exam
            }

    raise HTTPException(
        status_code=404,
        detail="Không tìm thấy ca thi"
    )


# =====================================================
# ADMIN
# DELETE /admin/exams/{exam_id}
#
# Đây là endpoint dùng để chứng minh:
# Middleware vẫn bảo vệ được endpoint
# ngay cả khi developer QUÊN Depends(require_admin)
# =====================================================

@app.delete("/admin/exams/{exam_id}")
def delete_exam(
    exam_id: int
):

    for exam in EXAMS:

        if exam["id"] == exam_id:

            EXAMS.remove(exam)

            return {
                "message": "Xóa ca thi thành công",
                "exam_id": exam_id
            }

    raise HTTPException(
        status_code=404,
        detail="Không tìm thấy ca thi"
    )


# =====================================================
# ADMIN
# GET /admin/results
# =====================================================

@app.get("/admin/results")
def get_all_results(
    current_user: dict = Depends(require_admin)
):

    return {
        "viewed_by": current_user["username"],
        "results": RESULTS
    }
    
# 16. Phần A – Phân tích Input/Output
# Dữ liệu trong JWT

# JWT của hệ thống chứa:

# Claim	Ý nghĩa	Ví dụ
# sub	Username người đăng nhập	student01
# role	Vai trò	user
# exp	Thời gian hết hạn	2026-08-19...

# Ví dụ payload:

# {
#     "sub": "student01",
#     "role": "user",
#     "exp": 1787120000
# }

# Không nên đưa những dữ liệu nhạy cảm như mật khẩu vào JWT.

# Dữ liệu cần lấy từ hệ thống

# JWT chỉ cho biết:

# Ai đang đăng nhập?
# Vai trò gì?
# Token còn hạn không?

# Còn dữ liệu nghiệp vụ phải lấy từ hệ thống:

# Thông tin ca thi
# Kết quả thi
# Chủ sở hữu kết quả
# Trạng thái ca thi

# Ví dụ:

# JWT
#  ↓
# student01
#  ↓
# Database
#  ↓
# Kết quả của student01
# Thông tin Request dùng để phân quyền

# Hệ thống sử dụng:

# HTTP Method
# +
# URL Path
# +
# JWT
# +
# Role
# +
# Resource ID
# +
# Owner

# Ví dụ:

# PATCH /admin/exams/10/lock

# Cần xác định:

# Method = PATCH
# Path = /admin/exams/10/lock
# Role = admin
# Exam ID = 10
# Khi được phép
# HTTP 200

# hoặc:

# HTTP 201

# tùy nghiệp vụ.

# Token không hợp lệ
# 401 Unauthorized

# Ví dụ:

# {
#     "detail": "Token không hợp lệ"
# }
# Token hết hạn
# 401 Unauthorized
# Token hợp lệ nhưng không đủ quyền
# 403 Forbidden

# Ví dụ:

# {
#     "detail": "Bạn không có quyền thực hiện chức năng này"
# }
# 17. Phần B – Hai giải pháp
# Giải pháp 1 – Dependency

# Ví dụ:

# @app.post("/admin/exams")
# def create_exam(
#     current_user: dict = Depends(require_admin)
# ):
#     ...

# Flow:

# Request
#    ↓
# JWT Authentication
#    ↓
# require_admin
#    ↓
# role == admin ?
#    ↓
# YES → Endpoint
# NO  → 403
# Ưu điểm
# Dễ đọc.
# Rõ endpoint nào cần quyền gì.
# Tích hợp tự nhiên với FastAPI.
# Dễ test.
# Dependency có thể tái sử dụng.
# Nhược điểm

# Có nguy cơ:

# @app.delete("/admin/exams/{id}")
# def delete_exam():
#     ...

# Developer quên:

# Depends(require_admin)

# → endpoint có thể bị bỏ sót bảo vệ.

# Đây chính là Bẫy 3.

# 18. Giải pháp 2 – Authorization Middleware

# Middleware đứng trước endpoint:

# Client
#  ↓
# CORS
#  ↓
# Authorization Middleware
#  ↓
# Endpoint

# Middleware kiểm tra:

# OPTIONS?
#  ↓
# YES → cho qua


# NO
#  ↓
# Public?
#  ↓
# YES → cho qua


# NO
#  ↓
# JWT
#  ↓
# Role
#  ↓
# Endpoint

# Ưu điểm lớn:

# Nếu developer tạo:

# @app.delete("/admin/exams/{id}")
# def delete_exam():
#     ...

# mà quên:

# Depends(require_admin)

# Middleware vẫn nhận diện:

# /admin/exams/10

# và kiểm tra Admin.

# 19. Phần C – Bảng so sánh
# Tiêu chí	Dependency	Middleware	Kết hợp
# Dễ đọc code	⭐⭐⭐⭐⭐	⭐⭐⭐	⭐⭐⭐⭐⭐
# Khả năng tái sử dụng	⭐⭐⭐⭐⭐	⭐⭐⭐⭐⭐	⭐⭐⭐⭐⭐
# Nguy cơ bỏ sót phân quyền	Cao	Thấp	Rất thấp
# Xử lý path parameter	Tốt	Cần Regex/Router matching	Tốt
# CORS preflight	Tốt	Dễ sai nếu không xử lý OPTIONS	Tốt
# Quyền sở hữu dữ liệu	Rất tốt	Không phù hợp	Rất tốt
# Khả năng kiểm thử	⭐⭐⭐⭐⭐	⭐⭐⭐⭐	⭐⭐⭐⭐⭐
# Khả năng bảo trì	⭐⭐⭐⭐⭐	⭐⭐⭐	⭐⭐⭐⭐⭐
# Hiệu năng	Tốt	Tốt	Tốt
# 20. Lựa chọn giải pháp
# Chọn: Giải pháp 3 – Middleware + Dependency

# Đây là phương án phù hợp nhất với hệ thống thi trực tuyến.

# Kiến trúc:

#                     CLIENT
#                        │
#                        ▼
#                 ┌──────────────┐
#                 │     CORS     │
#                 └──────┬───────┘
#                        │
#                        ▼
#           ┌────────────────────────┐
#           │ Authorization          │
#           │ Middleware             │
#           │                        │
#           │ - OPTIONS              │
#           │ - Public route         │
#           │ - JWT                  │
#           │ - Expiration           │
#           │ - Admin route          │
#           └───────────┬────────────┘
#                       │
#                       ▼
#           ┌────────────────────────┐
#           │ FastAPI Dependency     │
#           │                        │
#           │ require_admin          │
#           │ get_current_user       │
#           └───────────┬────────────┘
#                       │
#                       ▼
#               ┌───────────────┐
#               │   Endpoint    │
#               └───────┬───────┘
#                       │
#                       ▼
#              Ownership Check
#                       │
#                       ▼
#                   Database

# Lý do:

# Middleware đảm bảo các quy tắc bảo mật chung được áp dụng tập trung.

# Dependency làm cho authorization tại endpoint rõ ràng.

# Endpoint/service chịu trách nhiệm kiểm tra quyền sở hữu dữ liệu.

# Ví dụ:

# if current_user["username"] != username:
#     raise HTTPException(
#         status_code=403,
#         detail="Bạn chỉ được xem kết quả của chính mình"
#     )

# Đây là điều Middleware không nên xử lý vì Middleware không nên biết sâu về nghiệp vụ kết quả thi.

# 21. Mã giả / lưu đồ

# Có thể đưa phần này vào báo cáo:

# START
#   │
#   ▼
# Nhận HTTP Request
#   │
#   ▼
# Method == OPTIONS ?
#   │
#   ├── YES ──→ Cho CORS xử lý ──→ END
#   │
#   NO
#   │
#   ▼
# Endpoint public?
#   │
#   ├── YES ──→ Cho phép ──→ END
#   │
#   NO
#   │
#   ▼
# Có Authorization Header?
#   │
#   ├── NO ──→ 401
#   │
#   YES
#   │
#   ▼
# Giải mã JWT
#   │
#   ├── Sai/Hết hạn ──→ 401
#   │
#   YES
#   │
#   ▼
# Lấy username + role
#   │
#   ▼
# Admin route?
#   │
#   ├── YES ──→ role == admin?
#   │              │
#   │              ├── NO ──→ 403
#   │              │
#   │              YES
#   │              │
#   └──────────────┘
#   │
#   ▼
# Dependency kiểm tra quyền
#   │
#   ▼
# Endpoint
#   │
#   ▼
# Kiểm tra ownership
#   │
#   ├── Không sở hữu ──→ 403
#   │
#   └── Có quyền ──→ 200
# 22. Đối chiếu với 4 bẫy của đề
# Bẫy 1 – Path parameter

# Đề:

# PATCH /admin/exams/10/lock

# Không dùng:

# if path == "/admin/exams/{exam_id}/lock":

# vì sẽ sai.

# Ta dùng:

# re.compile(r"^/admin/exams/\d+/lock$")

# nên:

# /admin/exams/10/lock
# /admin/exams/20/lock
# /admin/exams/999/lock

# đều được nhận diện.

# Bẫy 2 – OPTIONS

# Middleware có:

# if method == "OPTIONS":
#     return await call_next(request)

# Do đó:

# OPTIONS /admin/exams

# không bị yêu cầu JWT.

# CORS có thể xử lý preflight.

# Bẫy 3 – Quên Dependency

# Endpoint:

# @app.delete("/admin/exams/{exam_id}")
# def delete_exam(
#     exam_id: int
# ):

# cố tình không có:

# Depends(require_admin)

# Nhưng Middleware vẫn có:

# re.compile(r"^/admin/exams/\d+$")

# Do đó User gọi:

# DELETE /admin/exams/1

# vẫn bị:

# 403

# Đây là ưu điểm lớn của phương án kết hợp.

# Bẫy 4 – User đổi ID

# User:

# student01

# gọi:

# GET /users/student02/results

# Không được chỉ kiểm tra:

# role == "user"

# mà phải:

# if current_user["username"] != username:
#     raise HTTPException(
#         status_code=403
#     )

# Admin thì được phép xem:

# student01
# student02
# ...
# 23. Tám test case bắt buộc

# Trong test_main.py đã có đủ:

# STT	Test	Kết quả
# 1	Token không hợp lệ	401
# 2	Token hết hạn	401
# 3	User gọi API Admin	403
# 4	Admin gọi API Admin	200
# 5	User xem kết quả của mình	200
# 6	User xem kết quả người khác	403
# 7	OPTIONS CORS preflight	200
# 8	/health công khai	200

# Mình còn thêm test:

# 9  Admin xem kết quả người khác
# 10 Path parameter /admin/exams/1/lock
# 11 User không được lock exam
# 12 User được xem /exams