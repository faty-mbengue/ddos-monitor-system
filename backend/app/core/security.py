"""Hachage des mots de passe, jetons JWT et dépendances de rôle."""

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.models.user import User, UserRole

# ---------------------------------------------------------------------------
# Hachage des mots de passe
# ---------------------------------------------------------------------------
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(password: str) -> str:
    """Hache un mot de passe en bcrypt."""
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    """Compare un mot de passe en clair a son empreinte bcrypt."""
    return pwd_context.verify(plain, hashed)


# ---------------------------------------------------------------------------
# Jetons JWT
# ---------------------------------------------------------------------------
def create_access_token(subject: str, role: str, expires_minutes: int | None = None) -> str:
    """Genere un jeton JWT signe portant le nom d'utilisateur et son role."""
    expire = datetime.now(UTC) + timedelta(
        minutes=expires_minutes or settings.ACCESS_TOKEN_EXPIRE_MINUTES
    )
    payload = {"sub": subject, "role": role, "exp": expire, "iat": datetime.now(UTC)}
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any] | None:
    """Decode un jeton JWT ; retourne None s'il est invalide ou expire."""
    try:
        return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    except JWTError:
        return None


# ---------------------------------------------------------------------------
# OAuth2 scheme (extrait le token du header Authorization: Bearer <token>)
# ---------------------------------------------------------------------------
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")


# ---------------------------------------------------------------------------
# Recuperation de l'utilisateur courant
# ---------------------------------------------------------------------------
def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    """
    Recupere l'utilisateur courant a partir du token JWT.
    Leve une exception 401 si le token est invalide ou l'utilisateur inexistant.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Identifiants invalides ou session expiree",
        headers={"WWW-Authenticate": "Bearer"},
    )

    payload = decode_access_token(token)
    if payload is None:
        raise credentials_exception

    username: str | None = payload.get("sub")
    if username is None:
        raise credentials_exception

    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise credentials_exception

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Compte desactive",
        )

    return user


# ---------------------------------------------------------------------------
# Dependance de role generique
# ---------------------------------------------------------------------------
def require_role(*allowed_roles: str | UserRole):
    """
    Dependance FastAPI pour restreindre l'acces selon le role.

    Usage :
        @router.get("/admin", dependencies=[Depends(require_role(UserRole.ADMIN))])
        @router.get("/tickets", dependencies=[Depends(require_role(
            UserRole.ANALYST_1, UserRole.ANALYST_2, UserRole.ADMIN
        ))])
    """
    # Normaliser les rôles en chaines de caracteres
    roles_str = {str(r) for r in allowed_roles}

    def role_checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in roles_str:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Role '{current_user.role}' non autorise. "
                    f"Roles requis : {sorted(roles_str)}"
                ),
            )
        return current_user

    return role_checker


# ---------------------------------------------------------------------------
# Dependances specifiques (raccourcis)
# ---------------------------------------------------------------------------
def require_admin(current_user: User = Depends(get_current_user)) -> User:
    """Reserve l'acces aux administrateurs."""
    if current_user.role != UserRole.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acces reserve aux administrateurs",
        )
    return current_user


def require_analyst_1(current_user: User = Depends(get_current_user)) -> User:
    """Reserve l'acces aux analystes niveau 1 (et admin)."""
    if current_user.role not in (UserRole.ANALYST_1, UserRole.ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acces reserve aux analystes niveau 1",
        )
    return current_user


def require_analyst_2(current_user: User = Depends(get_current_user)) -> User:
    """Reserve l'acces aux analystes niveau 2 (et admin)."""
    if current_user.role not in (UserRole.ANALYST_2, UserRole.ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acces reserve aux analystes niveau 2",
        )
    return current_user


def require_analyst_3(current_user: User = Depends(get_current_user)) -> User:
    """Requiert un analyste N3 ou admin."""
    if current_user.role not in ("analyst_3", "admin"):
        raise HTTPException(status_code=403, detail="Acces reserve a l'Analyste N3")
    return current_user


def require_any_analyst(current_user: User = Depends(get_current_user)) -> User:
    """Reserve l'acces a tous les analystes (N1, N2) et admin."""
    if current_user.role not in (
        UserRole.ANALYST_1,
        UserRole.ANALYST_2,
        UserRole.ANALYST_3,
        UserRole.ADMIN,
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acces reserve aux analystes",
        )
    return current_user
