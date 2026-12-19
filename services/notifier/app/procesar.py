import json
import logging
import time
from time import perf_counter
from typing import Any

import boto3
from botocore.exceptions import ClientError

from app.config import get_aws_region, get_table_name
from app.fcm import enviar
from app.modelos import Evento
from app.secretos import SecretosError, obtener_secretos_fcm

logger = logging.getLogger("notifier.procesar")
_TTL_SECONDS = 90 * 24 * 60 * 60
_RESERVA_SECONDS = 30
_ATTRIBUTE_NAMES = {
    "#id": "id",
    "#estado": "estado",
    "#reserva_hasta": "reserva_hasta",
    "#evento": "evento",
    "#creado_en": "creado_en",
    "#entregas": "entregas",
    "#expira_en": "expira_en",
}


def _log_id(evento: Evento) -> str:
    return "".join(char for char in evento.id if char.isprintable())[:100]


def _old_item_from_error(error: ClientError) -> dict[str, Any] | None:
    item = error.response.get("Item")
    if item:
        return item
    return None


def _get_attribute(item: dict[str, Any] | None, name: str) -> Any:
    if not item:
        return None
    value = item.get(name)
    if not isinstance(value, dict):
        return value
    for attribute_type in ("S", "N", "BOOL", "M", "L"):
        if attribute_type in value:
            return value[attribute_type]
    return None


def _reservation_update(
    client: Any,
    table_name: str,
    evento: Evento,
    now: int,
) -> dict[str, Any]:
    values = {
        ":pendiente": {"S": "PENDIENTE"},
        ":ahora": {"N": str(now)},
        ":reserva_hasta": {"N": str(now + _RESERVA_SECONDS)},
        ":evento": {
            "S": json.dumps(
                evento.model_dump(mode="json"),
                ensure_ascii=False,
                separators=(",", ":"),
            )
        },
        ":cero": {"N": "0"},
        ":uno": {"N": "1"},
        ":expira_en": {"N": str(now + _TTL_SECONDS)},
    }
    return client.update_item(
        TableName=table_name,
        Key={"id": {"S": evento.id}},
        ConditionExpression=(
            "attribute_not_exists(#id) OR (#estado = :pendiente AND #reserva_hasta < :ahora)"
        ),
        UpdateExpression=(
            "SET #estado = :pendiente, #reserva_hasta = :reserva_hasta, "
            "#evento = :evento, #creado_en = if_not_exists(#creado_en, :ahora), "
            "#entregas = if_not_exists(#entregas, :cero) + :uno, #expira_en = :expira_en"
        ),
        ExpressionAttributeNames=_ATTRIBUTE_NAMES,
        ExpressionAttributeValues=values,
        ReturnValuesOnConditionCheckFailure="ALL_OLD",
    )


def _release_reservation(client: Any, table_name: str, evento: Evento) -> None:
    client.update_item(
        TableName=table_name,
        Key={"id": {"S": evento.id}},
        UpdateExpression="SET #reserva_hasta = :cero",
        ExpressionAttributeNames={"#reserva_hasta": "reserva_hasta"},
        ExpressionAttributeValues={":cero": {"N": "0"}},
    )


def _mark_sent(client: Any, table_name: str, evento: Evento, now: int) -> None:
    client.update_item(
        TableName=table_name,
        Key={"id": {"S": evento.id}},
        UpdateExpression="SET #estado = :enviado, #enviado_en = :ahora",
        ExpressionAttributeNames={"#estado": "estado", "#enviado_en": "enviado_en"},
        ExpressionAttributeValues={
            ":enviado": {"S": "ENVIADO"},
            ":ahora": {"N": str(now)},
        },
    )


def procesar(evento: Evento) -> tuple[int, dict[str, str]]:
    started_at = perf_counter()
    result = "error"
    try:
        table_name = get_table_name()
        if not table_name:
            result = "dynamodb_error"
            return 503, {"resultado": "indisponible"}

        try:
            dynamodb = boto3.client("dynamodb", region_name=get_aws_region())
            now = int(time.time())
            _reservation_update(dynamodb, table_name, evento, now)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
                result = "dynamodb_error"
                return 503, {"resultado": "indisponible"}
            try:
                old_item = _old_item_from_error(exc)
                if old_item is None:
                    old_item = dynamodb.get_item(
                        TableName=table_name,
                        Key={"id": {"S": evento.id}},
                        ConsistentRead=True,
                    ).get("Item")
            except Exception:
                result = "dynamodb_error"
                return 503, {"resultado": "indisponible"}

            if _get_attribute(old_item, "estado") == "ENVIADO":
                result = "duplicado"
                return 200, {"resultado": "duplicado"}
            if _get_attribute(old_item, "estado") == "PENDIENTE":
                try:
                    reservation_until = int(_get_attribute(old_item, "reserva_hasta"))
                except (TypeError, ValueError):
                    reservation_until = now
                if reservation_until >= now:
                    result = "reserva_vigente"
                    return 503, {"resultado": "ocupado"}
            result = "dynamodb_error"
            return 503, {"resultado": "indisponible"}
        except Exception:
            result = "dynamodb_error"
            return 503, {"resultado": "indisponible"}

        try:
            cuenta, device_token = obtener_secretos_fcm()
        except SecretosError:
            try:
                _release_reservation(dynamodb, table_name, evento)
            except Exception:
                result = "dynamodb_error"
                return 503, {"resultado": "indisponible"}
            result = "ssm_error"
            return 503, {"resultado": "indisponible"}

        try:
            enviar(evento, cuenta, device_token)
        except Exception:
            try:
                _release_reservation(dynamodb, table_name, evento)
            except Exception:
                result = "dynamodb_error"
                return 503, {"resultado": "indisponible"}
            result = "fcm_error"
            return 503, {"resultado": "indisponible"}

        try:
            _mark_sent(dynamodb, table_name, evento, int(time.time()))
        except Exception:
            result = "dynamodb_error"
            return 503, {"resultado": "indisponible"}

        result = "enviado"
        return 200, {"resultado": "enviado"}
    finally:
        logger.info(
            "Notificación id=%s tipo=%s resultado=%s duracion_ms=%.2f",
            _log_id(evento),
            evento.tipo,
            result,
            (perf_counter() - started_at) * 1000,
        )
