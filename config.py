import os
from datetime import timedelta

from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))      # no pisa variables ya definidas en el entorno


def _req(nombre):
    v = os.environ.get(nombre, "").strip()
    if not v:
        raise RuntimeError(f"Falta la variable de entorno {nombre} (revisa tu archivo .env)")
    return v


class Config:
    SECRET_KEY = _req("SECRET_KEY")
    if len(SECRET_KEY) < 32 or SECRET_KEY.startswith("cambiar"):
        raise RuntimeError("SECRET_KEY débil o de ejemplo: usa scripts/setup_linux.sh o genera una "
                           "con: python3 -c 'import secrets; print(secrets.token_urlsafe(48))'")
    PUBLIC_URL = os.environ.get("PUBLIC_URL", "https://localhost:5000").rstrip("/")
    OIDC_METADATA_URL = _req("OIDC_METADATA_URL")
    OIDC_CLIENT_ID = os.environ.get("OIDC_CLIENT_ID", "cli-tickets-dev")
    OIDC_CLIENT_SECRET = os.environ.get("OIDC_CLIENT_SECRET") or None
    API_AUDIENCE = os.environ.get("API_AUDIENCE", OIDC_CLIENT_ID)
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
    MAX_CONTENT_LENGTH = 64 * 1024                  # cuerpos de petición pequeños
