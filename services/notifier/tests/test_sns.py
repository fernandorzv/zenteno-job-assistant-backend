import base64
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from app import main as main_module
from app import sns as sns_module

TOPIC_ARN = "arn:aws:sns:us-east-1:123456789012:demo-topic"
CERTIFICATE_URL = (
    "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-abcdef0123456789.pem"
)
EVENT = {
    "v": 1,
    "id": "demo:123456789012",
    "origen": "demo",
    "motivo": "nueva_accion",
    "tipo": "ENTREVISTA",
    "remitente": "Remitente Ejemplo",
    "empresa": "Empresa Ejemplo",
    "asunto": "Asunto inventado",
    "pasos": ["Revisar invitación"],
    "enlace": "https://mail.google.com/mail/u/0/#inbox/123456789012",
    "fecha": "2026-01-15T10:00:00-06:00",
    "intentos": 0,
}
client = TestClient(main_module.app)


@pytest.fixture(autouse=True)
def sns_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOPIC_ARN", TOPIC_ARN)
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    sns_module._CERTIFICATE_CACHE.clear()


@pytest.fixture
def signing_material(monkeypatch: pytest.MonkeyPatch) -> tuple[rsa.RSAPrivateKey, list[str]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sns.example.com")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(private_key, hashes.SHA256())
    )
    certificate_pem = certificate.public_bytes(Encoding.PEM)
    downloaded_urls: list[str] = []

    def fake_get(url: str, *, timeout: float, follow_redirects: bool) -> httpx.Response:
        assert timeout == 3.0
        assert follow_redirects is False
        downloaded_urls.append(url)
        return httpx.Response(
            200,
            content=certificate_pem,
            request=httpx.Request("GET", url),
        )

    monkeypatch.setattr(sns_module.httpx, "get", fake_get)
    yield private_key, downloaded_urls
    sns_module._CERTIFICATE_CACHE.clear()


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    if payload["Type"] == "Notification":
        fields = ["Message", "MessageId"]
        if "Subject" in payload:
            fields.append("Subject")
        fields.extend(["Timestamp", "TopicArn", "Type"])
    else:
        fields = ["Message", "MessageId", "SubscribeURL", "Timestamp", "Token", "TopicArn", "Type"]
    return "".join(f"{field}\n{payload[field]}\n" for field in fields).encode("utf-8")


def _signed_message(
    private_key: rsa.RSAPrivateKey,
    *,
    sns_type: str = "Notification",
    event: dict[str, Any] | None = None,
    include_subject: bool = False,
    timestamp: datetime | None = None,
    topic_arn: str = TOPIC_ARN,
    certificate_url: str = CERTIFICATE_URL,
) -> dict[str, Any]:
    message = {
        "v": 1,
        **EVENT,
        **(event or {}),
    }
    payload: dict[str, Any] = {
        "Type": sns_type,
        "MessageId": "message-demo-123",
        "Message": json.dumps(message, separators=(",", ":")),
        "Timestamp": (timestamp or datetime.now(timezone.utc)).isoformat().replace("+00:00", "Z"),
        "TopicArn": topic_arn,
        "SignatureVersion": "2",
        "SigningCertURL": certificate_url,
    }
    if include_subject:
        payload["Subject"] = "Tema inventado"
    if sns_type in {"SubscriptionConfirmation", "UnsubscribeConfirmation"}:
        payload.update(
            {
                "Message": "Confirmación inventada",
                "SubscribeURL": "https://example.com/subscribe/demo",
                "Token": "token-de-prueba",
            }
        )
    payload["Signature"] = base64.b64encode(
        private_key.sign(_canonical_bytes(payload), padding.PKCS1v15(), hashes.SHA256())
    ).decode("ascii")
    return payload


def _post(payload: dict[str, Any]) -> httpx.Response:
    return client.post(
        "/sns/eventos",
        content=json.dumps(payload),
        headers={"content-type": "text/plain"},
    )


def test_notification_firmada_valida_responde_200_y_procesa_una_vez(
    signing_material: tuple[rsa.RSAPrivateKey, list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    private_key, downloaded_urls = signing_material
    processed: list[Any] = []
    monkeypatch.setattr(
        main_module,
        "procesar",
        lambda evento: processed.append(evento) or (200, {"resultado": "pendiente"}),
    )

    response = _post(_signed_message(private_key))

    assert response.status_code == 200
    assert response.json() == {"resultado": "pendiente"}
    assert len(processed) == 1
    assert processed[0].id == EVENT["id"]
    assert downloaded_urls == [CERTIFICATE_URL]


@pytest.mark.parametrize("include_subject", [False, True])
def test_firma_valida_con_y_sin_subject(
    include_subject: bool,
    signing_material: tuple[rsa.RSAPrivateKey, list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    private_key, _ = signing_material
    processed: list[Any] = []
    monkeypatch.setattr(
        main_module,
        "procesar",
        lambda evento: processed.append(evento) or (200, {"resultado": "pendiente"}),
    )

    response = _post(_signed_message(private_key, include_subject=include_subject))

    assert response.status_code == 200
    assert len(processed) == 1


@pytest.mark.parametrize(
    "failure", ["altered_message", "signature_version", "topic", "old_timestamp"]
)
def test_rechaza_firma_topic_o_timestamp_invalidos_y_no_procesa(
    failure: str,
    signing_material: tuple[rsa.RSAPrivateKey, list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    private_key, _ = signing_material
    processed: list[Any] = []
    monkeypatch.setattr(main_module, "procesar", lambda evento: processed.append(evento))
    payload = _signed_message(private_key)
    if failure == "altered_message":
        payload["Message"] = json.dumps({**EVENT, "asunto": "mensaje alterado"})
    elif failure == "signature_version":
        payload["SignatureVersion"] = "1"
    elif failure == "topic":
        payload = _signed_message(private_key, topic_arn="arn:aws:sns:us-east-1:123456789012:otro")
    else:
        payload = _signed_message(
            private_key, timestamp=datetime.now(timezone.utc) - timedelta(hours=3)
        )

    response = _post(payload)

    assert response.status_code == 403
    assert processed == []


@pytest.mark.parametrize(
    "certificate_url",
    [
        "https://sns.us-east-1.amazonaws.com.evil.com/SimpleNotificationService-abc.pem",
        "http://sns.us-east-1.amazonaws.com/SimpleNotificationService-abc.pem",
        "https://sns.us-west-2.amazonaws.com/SimpleNotificationService-abc.pem",
    ],
)
def test_url_de_certificado_falso_se_rechaza_sin_descarga(
    certificate_url: str,
    signing_material: tuple[rsa.RSAPrivateKey, list[str]],
) -> None:
    private_key, downloaded_urls = signing_material

    response = _post(_signed_message(private_key, certificate_url=certificate_url))

    assert response.status_code == 403
    assert downloaded_urls == []


def test_falla_de_red_al_descargar_certificado_responde_503(
    signing_material: tuple[rsa.RSAPrivateKey, list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    private_key, _ = signing_material

    def fail_download(url: str, *, timeout: float, follow_redirects: bool) -> httpx.Response:
        raise httpx.ConnectError("conexión de prueba", request=httpx.Request("GET", url))

    monkeypatch.setattr(sns_module.httpx, "get", fail_download)

    response = _post(_signed_message(private_key))

    assert response.status_code == 503


def test_subscription_confirmation_confirma_sin_visitar_subscribe_url(
    signing_material: tuple[rsa.RSAPrivateKey, list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    private_key, downloaded_urls = signing_material
    calls: list[dict[str, str]] = []

    class FakeSNSClient:
        def confirm_subscription(self, **kwargs: str) -> dict[str, str]:
            calls.append(kwargs)
            return {}

    monkeypatch.setattr(sns_module.boto3, "client", lambda *args, **kwargs: FakeSNSClient())
    payload = _signed_message(private_key, sns_type="SubscriptionConfirmation")

    response = _post(payload)

    assert response.status_code == 200
    assert calls == [
        {
            "TopicArn": TOPIC_ARN,
            "Token": "token-de-prueba",
            "AuthenticateOnUnsubscribe": "true",
        }
    ]
    assert downloaded_urls == [CERTIFICATE_URL]


def test_unsubscribe_confirmation_responde_200_y_registra_advertencia(
    signing_material: tuple[rsa.RSAPrivateKey, list[str]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    private_key, _ = signing_material
    caplog.set_level(logging.WARNING, logger="notifier.sns")

    response = _post(_signed_message(private_key, sns_type="UnsubscribeConfirmation"))

    assert response.status_code == 200
    assert "UnsubscribeConfirmation" in caplog.text
    assert "confirmacion_baja" in caplog.text


def test_message_con_contrato_invalido_responde_400_y_no_procesa(
    signing_material: tuple[rsa.RSAPrivateKey, list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    private_key, _ = signing_material
    processed: list[Any] = []
    monkeypatch.setattr(main_module, "procesar", lambda evento: processed.append(evento))

    response = _post(_signed_message(private_key, event={"tipo": "TIPO_DESCONOCIDO"}))

    assert response.status_code == 400
    assert processed == []


def test_cuerpo_mayor_a_256_kb_responde_413() -> None:
    response = client.post(
        "/sns/eventos",
        content=b"x" * (256 * 1024 + 1),
        headers={"content-type": "text/plain"},
    )

    assert response.status_code == 413


def test_json_invalido_responde_400() -> None:
    response = client.post(
        "/sns/eventos",
        content="{esto no es json",
        headers={"content-type": "text/plain"},
    )

    assert response.status_code == 400


def test_otro_type_responde_400() -> None:
    response = _post({"Type": "Otro", "TopicArn": TOPIC_ARN})

    assert response.status_code == 400


def test_asunto_y_token_centinela_no_aparecen_en_logs(
    signing_material: tuple[rsa.RSAPrivateKey, list[str]],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    private_key, _ = signing_material
    subject_sentinel = "ASUNTO-CENTINELA-PRIVADO"
    token_sentinel = "TOKEN-CENTINELA-PRIVADO"

    class FakeSNSClient:
        def confirm_subscription(self, **kwargs: str) -> dict[str, str]:
            return {}

    monkeypatch.setattr(sns_module.boto3, "client", lambda *args, **kwargs: FakeSNSClient())
    caplog.set_level(logging.INFO, logger="notifier.sns")

    notification = _signed_message(
        private_key,
        include_subject=True,
        event={"asunto": subject_sentinel},
    )
    notification["Subject"] = subject_sentinel
    notification["Signature"] = base64.b64encode(
        private_key.sign(_canonical_bytes(notification), padding.PKCS1v15(), hashes.SHA256())
    ).decode("ascii")
    _post(notification)

    confirmation = _signed_message(private_key, sns_type="SubscriptionConfirmation")
    confirmation["Token"] = token_sentinel
    confirmation["Signature"] = base64.b64encode(
        private_key.sign(_canonical_bytes(confirmation), padding.PKCS1v15(), hashes.SHA256())
    ).decode("ascii")
    _post(confirmation)

    assert subject_sentinel not in caplog.text
    assert token_sentinel not in caplog.text
