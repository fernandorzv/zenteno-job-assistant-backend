import logging
import os

for _library_logger in ("boto3", "botocore", "httpx", "httpcore"):
    logging.getLogger(_library_logger).setLevel(logging.WARNING)

TOPIC_ARN = os.getenv("TOPIC_ARN")
AWS_REGION = os.getenv("AWS_REGION") or "us-east-1"
TABLA = os.getenv("TABLA")
SSM_FCM_CUENTA = os.getenv("SSM_FCM_CUENTA", "/zenteno/notifier/fcm-service-account")
SSM_FCM_TOKEN = os.getenv("SSM_FCM_TOKEN", "/zenteno/notifier/fcm-device-token")


def get_topic_arn() -> str | None:
    return os.getenv("TOPIC_ARN", TOPIC_ARN)


def get_aws_region() -> str:
    return os.getenv("AWS_REGION") or AWS_REGION


def get_table_name() -> str | None:
    return os.getenv("TABLA", TABLA)


def get_ssm_fcm_cuenta() -> str:
    return os.getenv("SSM_FCM_CUENTA", SSM_FCM_CUENTA)


def get_ssm_fcm_token() -> str:
    return os.getenv("SSM_FCM_TOKEN", SSM_FCM_TOKEN)
