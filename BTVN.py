# dependencies/authentication.py
import os
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from dotenv import load_dotenv

load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY", "fallback_secret")
ALGORITHM = os.getenv("ALGORITHM", "HS256")

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

# Fake DB user để test
FAKE_DB = {
    "admin1": {"username": "admin1", "role": "admin", "is_active": True},
    "user1": {"username": "user1", "role": "user", "is_active": True},
    "banned_user": {"username": "banned_user", "role": "user", "is_active": False},
}

async def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials / Token sai hoặc hết hạn",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None: # Lỗi thiếu trường sub
            raise credentials_exception
    except JWTError: # Lỗi sai chữ ký hoặc token hết hạn
        raise credentials_exception

    user = FAKE_DB.get(username)
    if user is None: # Người dùng không tồn tại
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    if not user.get("is_active"): # Chặn tài khoản không hoạt động
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Inactive user")

    return user

# dependencies/authorization.py
class RoleChecker:
    def __init__(self, allowed_roles: list):
        self.allowed_roles = allowed_roles

    def __call__(self, user: dict = Depends(get_current_user)):
        if user.get("role") not in self.allowed_roles:
            # User gọi API của Admin -> Lỗi 403 Forbidden
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Operation not permitted"
            )
        return user