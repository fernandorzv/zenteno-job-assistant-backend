import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema import ValidationError as SchemaValidationError
from pydantic import ValidationError

from app.modelos import Evento

ROOT = Path(__file__).resolve().parents[3]
SCHEMA = json.loads((ROOT / "contracts/evento-v1.schema.json").read_text(encoding="utf-8"))
EJEMPLO = json.loads((ROOT / "contracts/ejemplos/entrevista.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA, format_checker=FormatChecker())


def test_ejemplo_cumple_esquema_y_modelo() -> None:
    VALIDATOR.validate(EJEMPLO)
    assert Evento.model_validate(EJEMPLO).tipo == "ENTREVISTA"


@pytest.mark.parametrize(
    ("campo", "valor"),
    [
        ("v", 2),
        ("id", "sin-separador"),
        ("tipo", "TIPO_DESCONOCIDO"),
        ("enlace", "https://example.com/mensaje"),
        ("pasos", []),
        ("pasos", ["uno", "dos", "tres", "cuatro"]),
    ],
)
def test_datos_invalidos_fallan_en_esquema_y_modelo(campo: str, valor: object) -> None:
    evento_invalido = {**EJEMPLO, campo: valor}

    with pytest.raises(SchemaValidationError):
        VALIDATOR.validate(evento_invalido)
    with pytest.raises(ValidationError):
        Evento.model_validate(evento_invalido)


def test_campo_extra_se_ignora() -> None:
    evento_con_extra = {**EJEMPLO, "campo_extra": "dato inventado"}

    VALIDATOR.validate(evento_con_extra)
    modelo = Evento.model_validate(evento_con_extra)
    assert "campo_extra" not in modelo.model_dump()
