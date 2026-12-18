from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_healthz_responde_ok() -> None:
    response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"ok": True}


def test_documentacion_y_openapi_no_estan_disponibles() -> None:
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404
