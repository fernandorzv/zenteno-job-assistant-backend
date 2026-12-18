import os

TOPIC_ARN = os.getenv("TOPIC_ARN")
AWS_REGION = os.getenv("AWS_REGION") or "us-east-1"


def get_topic_arn() -> str | None:
    return os.getenv("TOPIC_ARN", TOPIC_ARN)


def get_aws_region() -> str:
    return os.getenv("AWS_REGION") or AWS_REGION
