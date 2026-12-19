import base64
import json
import threading
import time
from typing import Any
from urllib.parse import quote

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from app.modelos import Evento

_OAUTH_URL = "https://oauth2.googleapis.com/token"
_FCM_URL = "https://fcm.googleapis.com/v1/projects/{project_id}/messages:send"
_FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging"
_TOKEN_CACHE_SECONDS = 3300.0
_TOKEN_LOCK = threading.Lock()
_ACCESS_TOKEN: str | None = None
_ACCESS_TOKEN_EXPIRES_AT = 0.0
_EMOJIS = {
    "ENTREVISTA": "📅",
    "PRUEBA_TECNICA": "🧪",
    "VERIFICACION": "🔑",
    "OFERTA": "💰",
    "DOCUMENTOS": "📄",
    "MENSAJE_RECLUTADOR": "💬",
    "OTRO": "📌",
}


class FCMError(RuntimeError):
    """Falló la autenticación OAuth o el envío a FCM."""


def _base64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _crear_assertion(cuenta: dict[str, Any]) -> str:
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iss": cuenta["client_email"],
        "scope": _FCM_SCOPE,
        "aud": _OAUTH_URL,
        "iat": now,
        "exp": now + 3600,
    }
    signing_input = (
        f"{_base64url(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_base64url(json.dumps(claims, separators=(',', ':')).encode('utf-8'))}"
    )
    try:
        private_key = serialization.load_pem_private_key(
            cuenta["private_key"].encode("utf-8"),
            password=None,
        )
        if not isinstance(private_key, rsa.RSAPrivateKey):
            raise FCMError("La llave de servicio no es RSA")
        signature = private_key.sign(
            signing_input.encode("ascii"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except FCMError:
        raise
    except Exception as exc:
        raise FCMError("No se pudo firmar la solicitud OAuth") from exc
    return f"{signing_input}.{_base64url(signature)}"


def _obtener_access_token(cuenta: dict[str, Any]) -> str:
    global _ACCESS_TOKEN, _ACCESS_TOKEN_EXPIRES_AT

    with _TOKEN_LOCK:
        if _ACCESS_TOKEN is not None and time.monotonic() < _ACCESS_TOKEN_EXPIRES_AT:
            return _ACCESS_TOKEN

        assertion = _crear_assertion(cuenta)
        try:
            response = httpx.post(
                _OAUTH_URL,
                data={
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": assertion,
                },
                timeout=5.0,
            )
            if not response.is_success:
                raise FCMError("OAuth rechazó la solicitud")
            access_token = response.json().get("access_token")
            if not isinstance(access_token, str) or not access_token:
                raise FCMError("OAuth no devolvió un token válido")
        except FCMError:
            raise
        except Exception as exc:
            raise FCMError("No se pudo obtener un token OAuth") from exc

        _ACCESS_TOKEN = access_token
        _ACCESS_TOKEN_EXPIRES_AT = time.monotonic() + _TOKEN_CACHE_SECONDS
        return access_token


def invalidar_access_token() -> None:
    global _ACCESS_TOKEN, _ACCESS_TOKEN_EXPIRES_AT
    with _TOKEN_LOCK:
        _ACCESS_TOKEN = None
        _ACCESS_TOKEN_EXPIRES_AT = 0.0


def crear_mensaje(evento: Evento, device_token: str) -> dict[str, Any]:
    title_prefix = "Nuevo mensaje · " if evento.motivo == "mensaje_nuevo" else ""
    title = (
        f"{title_prefix}{_EMOJIS[evento.tipo]} {evento.tipo.replace('_', ' ')} · {evento.remitente}"
    )[:80]
    body = (
        evento.asunto
        + "\n\n"
        + "\n".join(f"{index}. {step}" for index, step in enumerate(evento.pasos, start=1))
    )
    data = {
        "v": "1",
        "id": evento.id,
        "tipo": evento.tipo,
        "motivo": evento.motivo,
        "remitente": evento.remitente,
        "empresa": evento.empresa,
        "asunto": evento.asunto,
        "pasos": json.dumps(evento.pasos, ensure_ascii=False),
        "enlace": evento.enlace,
        "fecha": evento.fecha,
    }
    return {
        "message": {
            "token": device_token,
            "notification": {"title": title, "body": body},
            "android": {"priority": "HIGH", "notification": {"channel_id": "acciones"}},
            "data": data,
        }
    }


def enviar(evento: Evento, cuenta: dict[str, Any], device_token: str) -> None:
    access_token = _obtener_access_token(cuenta)
    url = _FCM_URL.format(project_id=quote(cuenta["project_id"], safe=""))
    try:
        response = httpx.post(
            url,
            json=crear_mensaje(evento, device_token),
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=5.0,
        )
    except Exception as exc:
        raise FCMError("No se pudo enviar el aviso") from exc

    if response.status_code == 401:
        invalidar_access_token()
        raise FCMError("FCM rechazó el token de acceso")
    if not response.is_success:
        raise FCMError("FCM rechazó el envío")


def invalidar_cache_access_token() -> None:
    invalidar_access_token()
