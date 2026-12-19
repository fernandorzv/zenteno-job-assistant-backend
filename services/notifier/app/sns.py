import base64
import binascii
import logging
import re
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
import httpx
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from app.config import get_aws_region

logger = logging.getLogger("notifier.sns")

_CERT_URL_PATTERN = re.compile(
    r"^https://sns\.us-east-1\.amazonaws\.com/SimpleNotificationService-[0-9a-f]+\.pem$"
)
_CERTIFICATE_CACHE: dict[str, bytes] = {}
_CERTIFICATE_CACHE_LOCK = threading.Lock()
_MAX_MESSAGE_AGE = timedelta(hours=2)


class SNSVerificationError(ValueError):
    """The SNS message cannot be trusted."""


class SNSCertificateDownloadError(RuntimeError):
    """The SNS signing certificate could not be downloaded."""


def _canonical_message(payload: dict[str, Any]) -> bytes:
    sns_type = payload.get("Type")
    if sns_type == "Notification":
        fields = ["Message", "MessageId"]
        if "Subject" in payload:
            fields.append("Subject")
        fields.extend(["Timestamp", "TopicArn", "Type"])
    elif sns_type in {"SubscriptionConfirmation", "UnsubscribeConfirmation"}:
        fields = ["Message", "MessageId", "SubscribeURL", "Timestamp", "Token", "TopicArn", "Type"]
    else:
        raise SNSVerificationError("unsupported SNS message type")

    chunks: list[str] = []
    for field in fields:
        value = payload.get(field)
        if not isinstance(value, str):
            raise SNSVerificationError("invalid SNS signing field")
        chunks.append(f"{field}\n{value}\n")
    return "".join(chunks).encode("utf-8")


def _validate_timestamp(value: Any, now: datetime | None = None) -> None:
    if not isinstance(value, str):
        raise SNSVerificationError("invalid SNS timestamp")
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SNSVerificationError("invalid SNS timestamp") from exc
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise SNSVerificationError("invalid SNS timestamp")

    current_time = now or datetime.now(timezone.utc)
    if current_time - timestamp > _MAX_MESSAGE_AGE:
        raise SNSVerificationError("stale SNS message")


def _download_certificate(certificate_url: str) -> bytes:
    with _CERTIFICATE_CACHE_LOCK:
        cached_certificate = _CERTIFICATE_CACHE.get(certificate_url)
        if cached_certificate is not None:
            return cached_certificate

        try:
            response = httpx.get(certificate_url, timeout=3.0, follow_redirects=False)
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise SNSCertificateDownloadError from exc

        certificate = response.content
        _CERTIFICATE_CACHE[certificate_url] = certificate
        return certificate


def verify_sns_message(payload: dict[str, Any], now: datetime | None = None) -> None:
    if payload.get("SignatureVersion") != "2":
        raise SNSVerificationError("unsupported SNS signature version")

    certificate_url = payload.get("SigningCertURL")
    if not isinstance(certificate_url, str) or not _CERT_URL_PATTERN.fullmatch(certificate_url):
        raise SNSVerificationError("invalid SNS certificate URL")

    _validate_timestamp(payload.get("Timestamp"), now=now)
    canonical = _canonical_message(payload)

    try:
        signature = base64.b64decode(payload.get("Signature", ""), validate=True)
    except (binascii.Error, TypeError, ValueError) as exc:
        raise SNSVerificationError("invalid SNS signature") from exc

    try:
        certificate = x509.load_pem_x509_certificate(_download_certificate(certificate_url))
        public_key = certificate.public_key()
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise SNSVerificationError("SNS certificate does not contain an RSA key")
        public_key.verify(signature, canonical, padding.PKCS1v15(), hashes.SHA256())
    except SNSCertificateDownloadError:
        raise
    except SNSVerificationError:
        raise
    except (ValueError, InvalidSignature) as exc:
        raise SNSVerificationError("invalid SNS signature") from exc
    except Exception as exc:
        raise SNSVerificationError("invalid SNS signature") from exc


def confirm_subscription(topic_arn: str, token: str) -> None:
    client = boto3.client("sns", region_name=get_aws_region())
    client.confirm_subscription(
        TopicArn=topic_arn,
        Token=token,
        AuthenticateOnUnsubscribe="true",
    )
