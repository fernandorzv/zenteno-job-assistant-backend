FROM public.ecr.aws/docker/library/python:3.13-slim AS build

COPY --from=ghcr.io/astral-sh/uv:0.14 /uv /bin/uv

WORKDIR /src
COPY pyproject.toml uv.lock ./

RUN uv export --frozen --no-dev --no-emit-project -o req.txt \
    && uv pip install --system --target /deps -r req.txt

FROM public.ecr.aws/docker/library/python:3.13-slim

COPY --from=public.ecr.aws/awsguru/aws-lambda-adapter:1.1.0 /lambda-adapter /opt/extensions/lambda-adapter

ENV AWS_LWA_PORT=8000 \
    AWS_LWA_READINESS_CHECK_PATH=/healthz \
    PYTHONPATH=/var/task/deps \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /var/task
COPY --from=build /deps ./deps
COPY app ./app

USER 1000

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
