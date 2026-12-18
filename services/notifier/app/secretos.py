import json
import threading
from time import monotonic
from typing import Any

import boto3

from app.config import get_aws_region, get_ssm_fcm_cuenta, get_ssm_fcm_token

_CACHE_SECONDS = 300.0
_CACHE_LOCK = threading.Lock()
_CACHED_SECRETS: tuple[dict[str, Any], str] | None = None
_CACHE_EXPIRES_AT = 0.0


class SecretosError(RuntimeError):
    """Los parámetros necesarios para FCM no están disponibles o no son válidos."""


def obtener_secretos_fcm() -> tuple[dict[str, Any], str]:
    global _CACHE_EXPIRES_AT, _CACHED_SECRETS

    with _CACHE_LOCK:
        now = monotonic()
        if _CACHED_SECRETS is not None and now < _CACHE_EXPIRES_AT:
            cuenta, token = _CACHED_SECRETS
            return cuenta.copy(), token

        names = [get_ssm_fcm_cuenta(), get_ssm_fcm_token()]
        try:
            response = boto3.client("ssm", region_name=get_aws_region()).get_parameters(
                Names=names,
                WithDecryption=True,
            )
            values = {
                parameter["Name"]: parameter["Value"]
                for parameter in response.get("Parameters", [])
                if parameter.get("Name") and parameter.get("Value")
            }
            cuenta_raw = values.get(names[0])
            token = values.get(names[1])
            if not cuenta_raw or not token:
                raise SecretosError("Faltan parámetros de FCM")

            cuenta = json.loads(cuenta_raw)
            if not isinstance(cuenta, dict) or any(
                not isinstance(cuenta.get(field), str) or not cuenta[field]
                for field in ("project_id", "client_email", "private_key")
            ):
                raise SecretosError("La cuenta de servicio no es válida")
        except SecretosError:
            raise
        except Exception as exc:
            raise SecretosError("No se pudieron leer los parámetros de FCM") from exc

        _CACHED_SECRETS = (cuenta, token)
        _CACHE_EXPIRES_AT = monotonic() + _CACHE_SECONDS
        return cuenta.copy(), token


def invalidar_cache_secretos() -> None:
    global _CACHE_EXPIRES_AT, _CACHED_SECRETS
    with _CACHE_LOCK:
        _CACHE_EXPIRES_AT = 0.0
        _CACHED_SECRETS = None
