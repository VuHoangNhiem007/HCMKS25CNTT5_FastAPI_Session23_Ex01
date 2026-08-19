# dependencies.py

from fastapi import Depends, HTTPException, Request, status


def get_current_user(request: Request):

    username = getattr(
        request.state,
        "username",
        None
    )

    role = getattr(
        request.state,
        "role",
        None
    )

    if not username or not role:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Chưa xác thực"
        )

    return {
        "username": username,
        "role": role
    }


def require_admin(
    current_user: dict = Depends(get_current_user)
):

    if current_user["role"] != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Chỉ Admin mới được thực hiện chức năng này"
        )

    return current_user