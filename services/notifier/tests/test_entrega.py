import base64
import json
import logging
import time
from typing import Any
from urllib.parse import parse_qs

import boto3
import httpx
import pytest
import respx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from moto import mock_aws

from app import fcm, secretos
from app.config import get_ssm_fcm_cuenta, get_ssm_fcm_token
from app.modelos import Evento
from app.procesar import procesar

REGION = "us-east-1"
TABLE = "notifier-events-demo"
PROJECT_ID = "project-demo"
OAUTH_URL = "https://oauth2.googleapis.com/token"
FCM_URL = f"https://fcm.googleapis.com/v1/projects/{PROJECT_ID}/messages:send"
DEVICE_TOKEN = "device-token-demo"
EVENT_DATA = {
    "v": 1,
    "id": "demo:123456789012",
    "origen": "demo",
    "motivo": "nueva_accion",
    "tipo": "ENTREVISTA",
    "remitente": "Remitente Ejemplo",
    "empresa": "Empresa Ejemplo",
    "asunto": "Asunto de prueba",
    "pasos": ["Paso uno", "Paso dos"],
    "enlace": "https://mail.google.com/mail/u/0/#inbox/123456789012",
    "fecha": "2026-02-03T11:12:13Z",
    "intentos": 0,
}
EMOJIS = {
    "ENTREVISTA": "📅",
    "PRUEBA_TECNICA": "🧪",
    "VERIFICACION": "🔑",
    "OFERTA": "💰",
    "DOCUMENTOS": "📄",
    "MENSAJE_RECLUTADOR": "💬",
    "OTRO": "📌",
}


@pytest.fixture(scope="session")
def rsa_service_account() -> tuple[str, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_key_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    account = {
        "type": "service_account",
        "project_id": PROJECT_ID,
        "client_email": "notifier@example.com",
        "private_key": private_key_pem,
    }
    return private_key_pem, account


@pytest.fixture
def aws_context(
    monkeypatch: pytest.MonkeyPatch,
    rsa_service_account: tuple[str, dict[str, Any]],
) -> dict[str, Any]:
    monkeypatch.setenv("AWS_REGION", REGION)
    monkeypatch.setenv("TABLA", TABLE)
    monkeypatch.delenv("SSM_FCM_CUENTA", raising=False)
    monkeypatch.delenv("SSM_FCM_TOKEN", raising=False)
    secretos.invalidar_cache_secretos()
    fcm.invalidar_access_token()

    private_key_pem, account = rsa_service_account
    moto = mock_aws()
    moto.start()
    dynamodb = boto3.client("dynamodb", region_name=REGION)
    dynamodb.create_table(
        TableName=TABLE,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ssm = boto3.client("ssm", region_name=REGION)
    ssm.put_parameter(
        Name=get_ssm_fcm_cuenta(),
        Value=json.dumps(account),
        Type="SecureString",
    )
    ssm.put_parameter(
        Name=get_ssm_fcm_token(),
        Value=DEVICE_TOKEN,
        Type="SecureString",
    )
    context = {
        "account": account,
        "dynamodb": dynamodb,
        "private_key_pem": private_key_pem,
        "ssm": ssm,
    }
    try:
        yield context
    finally:
        secretos.invalidar_cache_secretos()
        fcm.invalidar_access_token()
        moto.stop()


@pytest.fixture
def http_mock() -> Any:
    with respx.mock(assert_all_called=False) as router:
        yield router


def _event(**updates: Any) -> Evento:
    return Evento.model_validate({**EVENT_DATA, **updates})


def _mock_successful_fcm(router: Any) -> tuple[Any, Any]:
    oauth = router.post(OAUTH_URL).mock(
        return_value=httpx.Response(200, json={"access_token": "access-token-demo"})
    )
    send = router.post(FCM_URL).mock(return_value=httpx.Response(200, json={"name": "sent"}))
    return oauth, send


def _stored_item(dynamodb: Any, event_id: str) -> dict[str, Any]:
    return dynamodb.get_item(
        TableName=TABLE,
        Key={"id": {"S": event_id}},
        ConsistentRead=True,
    )["Item"]


def _put_reservation(dynamodb: Any, event_id: str, reservation_until: int) -> None:
    dynamodb.put_item(
        TableName=TABLE,
        Item={
            "id": {"S": event_id},
            "estado": {"S": "PENDIENTE"},
            "reserva_hasta": {"N": str(reservation_until)},
        },
    )


def test_evento_nuevo_se_guarda_y_envia_una_vez(
    aws_context: dict[str, Any], http_mock: Any
) -> None:
    oauth, send = _mock_successful_fcm(http_mock)

    status, response = procesar(_event())

    item = _stored_item(aws_context["dynamodb"], EVENT_DATA["id"])
    assert (status, response) == (200, {"resultado": "enviado"})
    assert send.call_count == 1
    assert oauth.call_count == 1
    assert item["estado"]["S"] == "ENVIADO"
    assert int(item["entregas"]["N"]) == 1
    assert "enviado_en" in item


def test_mismo_evento_dos_veces_solo_envia_una_vez(
    aws_context: dict[str, Any], http_mock: Any
) -> None:
    _mock_successful_fcm(http_mock)

    first = procesar(_event())
    second = procesar(_event())

    assert first == (200, {"resultado": "enviado"})
    assert second == (200, {"resultado": "duplicado"})
    assert http_mock.calls.call_count == 2


def test_fcm_falla_luego_envia_y_actualiza_estado(
    aws_context: dict[str, Any], http_mock: Any
) -> None:
    http_mock.post(OAUTH_URL).mock(
        return_value=httpx.Response(200, json={"access_token": "access-token-demo"})
    )
    send = http_mock.post(FCM_URL).mock(
        side_effect=[httpx.Response(500), httpx.Response(200, json={"name": "sent"})]
    )

    failed = procesar(_event())
    after_failure = _stored_item(aws_context["dynamodb"], EVENT_DATA["id"])
    succeeded = procesar(_event())

    assert failed == (503, {"resultado": "indisponible"})
    assert after_failure["estado"]["S"] == "PENDIENTE"
    assert after_failure["reserva_hasta"]["N"] == "0"
    assert succeeded == (200, {"resultado": "enviado"})
    assert _stored_item(aws_context["dynamodb"], EVENT_DATA["id"])["estado"]["S"] == "ENVIADO"
    assert send.call_count == 2


def test_reserva_vigente_devuelve_503_sin_enviar(
    aws_context: dict[str, Any], http_mock: Any
) -> None:
    event = _event()
    _put_reservation(aws_context["dynamodb"], event.id, int(time.time()) + 60)
    _mock_successful_fcm(http_mock)

    response = procesar(event)

    assert response == (503, {"resultado": "ocupado"})
    assert http_mock.calls.call_count == 0


def test_reserva_vencida_permite_envio(aws_context: dict[str, Any], http_mock: Any) -> None:
    event = _event()
    _put_reservation(aws_context["dynamodb"], event.id, int(time.time()) - 1)
    _mock_successful_fcm(http_mock)

    response = procesar(event)

    assert response == (200, {"resultado": "enviado"})
    assert http_mock.calls.call_count == 2


def test_fcm_401_invalida_token_y_el_siguiente_intento_pide_otro(
    aws_context: dict[str, Any], http_mock: Any
) -> None:
    oauth = http_mock.post(OAUTH_URL).mock(
        side_effect=[
            httpx.Response(200, json={"access_token": "access-token-one"}),
            httpx.Response(200, json={"access_token": "access-token-two"}),
        ]
    )
    send = http_mock.post(FCM_URL).mock(
        side_effect=[httpx.Response(401), httpx.Response(200, json={"name": "sent"})]
    )

    failed = procesar(_event())
    succeeded = procesar(_event())

    assert failed[0] == 503
    assert succeeded == (200, {"resultado": "enviado"})
    assert oauth.call_count == 2
    assert send.call_count == 2
    assert send.calls[0].request.headers["Authorization"] == "Bearer access-token-one"
    assert send.calls[1].request.headers["Authorization"] == "Bearer access-token-two"


def test_access_token_se_reutiliza_entre_envios(
    aws_context: dict[str, Any], http_mock: Any
) -> None:
    oauth, send = _mock_successful_fcm(http_mock)

    assert procesar(_event()) == (200, {"resultado": "enviado"})
    assert procesar(_event(id="demo:987654321012")) == (200, {"resultado": "enviado"})

    assert oauth.call_count == 1
    assert send.call_count == 2


def test_oauth_usa_jwt_rs256_con_claims_y_grant_requeridos(
    aws_context: dict[str, Any], http_mock: Any
) -> None:
    oauth = http_mock.post(OAUTH_URL).mock(
        return_value=httpx.Response(200, json={"access_token": "access-token-demo"})
    )

    assert fcm._obtener_access_token(aws_context["account"]) == "access-token-demo"

    form = parse_qs(oauth.calls[0].request.content.decode("ascii"))
    assert form["grant_type"] == ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
    assertion = form["assertion"][0]
    encoded_header, encoded_claims, encoded_signature = assertion.split(".")

    def decode_part(segment: str) -> bytes:
        return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))

    header = json.loads(decode_part(encoded_header))
    claims = json.loads(decode_part(encoded_claims))
    private_key = serialization.load_pem_private_key(
        aws_context["private_key_pem"].encode("ascii"),
        password=None,
    )
    private_key.public_key().verify(
        decode_part(encoded_signature),
        f"{encoded_header}.{encoded_claims}".encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    assert header == {"alg": "RS256", "typ": "JWT"}
    assert claims["iss"] == "notifier@example.com"
    assert claims["scope"] == "https://www.googleapis.com/auth/firebase.messaging"
    assert claims["aud"] == OAUTH_URL
    assert claims["exp"] == claims["iat"] + 3600


def test_secretos_ssm_se_cachean_en_memoria(aws_context: dict[str, Any]) -> None:
    _, original_token = secretos.obtener_secretos_fcm()
    aws_context["ssm"].put_parameter(
        Name=get_ssm_fcm_token(),
        Value="device-token-rotated",
        Type="SecureString",
        Overwrite=True,
    )

    _, cached_token = secretos.obtener_secretos_fcm()
    secretos.invalidar_cache_secretos()
    _, refreshed_token = secretos.obtener_secretos_fcm()

    assert original_token == DEVICE_TOKEN
    assert cached_token == DEVICE_TOKEN
    assert refreshed_token == "device-token-rotated"


@pytest.mark.parametrize("motivo", ["nueva_accion", "mensaje_nuevo"])
@pytest.mark.parametrize("tipo", list(EMOJIS))
def test_payload_fcm_para_todos_los_tipos_y_motivos(
    aws_context: dict[str, Any], tipo: str, motivo: str
) -> None:
    event = _event(tipo=tipo, motivo=motivo)

    payload = fcm.crear_mensaje(event, DEVICE_TOKEN)["message"]

    prefix = "Nuevo mensaje · " if motivo == "mensaje_nuevo" else ""
    assert (
        payload["notification"]["title"]
        == (f"{prefix}{EMOJIS[tipo]} {tipo.replace('_', ' ')} · {event.remitente}")[:80]
    )
    assert payload["notification"]["body"] == "Asunto de prueba\n\n1. Paso uno\n2. Paso dos"
    assert payload["token"] == DEVICE_TOKEN
    assert payload["android"] == {
        "priority": "HIGH",
        "notification": {"channel_id": "acciones"},
    }
    data = payload["data"]
    assert data["v"] == "1"
    assert json.loads(data["pasos"]) == event.pasos
    assert data["fecha"] == EVENT_DATA["fecha"]
    assert all(isinstance(value, str) for value in data.values())


def test_oauth_error_libera_reserva_y_responde_503(
    aws_context: dict[str, Any], http_mock: Any
) -> None:
    http_mock.post(OAUTH_URL).mock(return_value=httpx.Response(500))

    response = procesar(_event())

    assert response == (503, {"resultado": "indisponible"})
    item = _stored_item(aws_context["dynamodb"], EVENT_DATA["id"])
    assert item["estado"]["S"] == "PENDIENTE"
    assert item["reserva_hasta"]["N"] == "0"


def test_ssm_sin_parametro_devuelve_503(aws_context: dict[str, Any], http_mock: Any) -> None:
    aws_context["ssm"].delete_parameter(Name=get_ssm_fcm_token())

    status, response = procesar(_event())

    assert (status, response) == (503, {"resultado": "indisponible"})
    assert http_mock.calls.call_count == 0
    item = _stored_item(aws_context["dynamodb"], EVENT_DATA["id"])
    assert item["estado"]["S"] == "PENDIENTE"
    assert item["reserva_hasta"]["N"] == "0"


def test_dynamodb_sin_tabla_devuelve_503(
    aws_context: dict[str, Any],
    http_mock: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TABLA", "tabla-inexistente")

    status, response = procesar(_event())

    assert (status, response) == (503, {"resultado": "indisponible"})
    assert http_mock.calls.call_count == 0


def test_token_llave_privada_asunto_y_remitente_no_salen_en_logs_ni_respuestas(
    aws_context: dict[str, Any],
    http_mock: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    device_token_sentinel = "DEVICE-TOKEN-CENTINELA"
    subject_sentinel = "ASUNTO-CENTINELA"
    sender_sentinel = "REMITENTE-CENTINELA"
    private_key_pem = aws_context["private_key_pem"]
    secretos.invalidar_cache_secretos()
    aws_context["ssm"].put_parameter(
        Name=get_ssm_fcm_token(),
        Value=device_token_sentinel,
        Type="SecureString",
        Overwrite=True,
    )
    account = {**aws_context["account"], "private_key": private_key_pem}
    aws_context["ssm"].put_parameter(
        Name=get_ssm_fcm_cuenta(),
        Value=json.dumps(account),
        Type="SecureString",
        Overwrite=True,
    )
    _mock_successful_fcm(http_mock)
    event = _event(asunto=subject_sentinel, remitente=sender_sentinel)
    caplog.set_level(logging.INFO)

    status, response = procesar(event)

    logged = caplog.text
    returned = json.dumps(response)
    assert status == 200
    for sentinel in (device_token_sentinel, subject_sentinel, sender_sentinel, private_key_pem):
        assert sentinel not in logged
        assert sentinel not in returned
