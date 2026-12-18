import json
import logging
from time import perf_counter
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from app.config import get_topic_arn
from app.modelos import Evento
from app.procesar import procesar
from app.sns import (
    SNSCertificateDownloadError,
    SNSVerificationError,
    confirm_subscription,
    verify_sns_message,
)

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
logger = logging.getLogger("notifier.sns")
_MAX_BODY_SIZE = 256 * 1024
_SNS_TYPES = {"Notification", "SubscriptionConfirmation", "UnsubscribeConfirmation"}


async def _read_bounded_body(request: Request) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > _MAX_BODY_SIZE:
                raise HTTPException(status_code=413, detail="Request body too large")
        except ValueError:
            pass

    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > _MAX_BODY_SIZE:
            raise HTTPException(status_code=413, detail="Request body too large")
    return bytes(body)


def _safe_type(payload: dict[str, Any]) -> str:
    value = payload.get("Type")
    return value if isinstance(value, str) and value in _SNS_TYPES else "desconocido"


def _safe_log_id(value: str) -> str:
    return "".join(char for char in value if char.isprintable())[:100]


@app.get("/healthz")
def healthz() -> dict[str, bool]:
    return {"ok": True}


@app.post("/sns/eventos")
async def recibir_evento_sns(request: Request) -> JSONResponse:
    started_at = perf_counter()
    event_id: str | None = None
    event_type: str | None = None
    result = "error"

    try:
        raw_body = await _read_bounded_body(request)
        try:
            payload = json.loads(raw_body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise HTTPException(status_code=400, detail="Invalid JSON") from None
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Invalid SNS message")

        sns_type = _safe_type(payload)
        topic_arn = get_topic_arn()
        if not topic_arn:
            raise HTTPException(status_code=503, detail="SNS topic is not configured")
        if payload.get("TopicArn") != topic_arn:
            raise HTTPException(status_code=403, detail="SNS topic is not allowed")

        if sns_type == "desconocido":
            raise HTTPException(status_code=400, detail="Unsupported SNS message type")

        try:
            await run_in_threadpool(verify_sns_message, payload)
        except SNSCertificateDownloadError:
            raise HTTPException(
                status_code=503, detail="Could not download SNS certificate"
            ) from None
        except SNSVerificationError:
            raise HTTPException(status_code=403, detail="SNS signature is invalid") from None

        if sns_type == "SubscriptionConfirmation":
            token = payload["Token"]
            await run_in_threadpool(confirm_subscription, topic_arn, token)
            result = "confirmacion_suscripcion"
            return JSONResponse(status_code=200, content={"ok": True})

        if sns_type == "UnsubscribeConfirmation":
            result = "confirmacion_baja"
            logger.warning(
                "SNS id=%s tipo=%s resultado=%s duracion_ms=%.2f",
                event_id,
                event_type,
                result,
                (perf_counter() - started_at) * 1000,
            )
            return JSONResponse(status_code=200, content={"ok": True})

        try:
            evento = Evento.model_validate_json(payload["Message"])
        except (KeyError, TypeError, ValidationError):
            raise HTTPException(
                status_code=400, detail="SNS notification message is invalid"
            ) from None

        event_id = evento.id
        event_type = evento.tipo
        status_code, response = await run_in_threadpool(procesar, evento)
        result = f"http_{status_code}"
        return JSONResponse(status_code=status_code, content=response)
    except HTTPException as exc:
        result = f"http_{exc.status_code}"
        raise
    finally:
        if result != "confirmacion_baja":
            logger.info(
                "SNS id=%s tipo=%s resultado=%s duracion_ms=%.2f",
                _safe_log_id(event_id) if event_id else None,
                event_type,
                result,
                (perf_counter() - started_at) * 1000,
            )
