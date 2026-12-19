from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Evento(BaseModel):
    model_config = ConfigDict(extra="ignore")

    v: Literal[1]
    id: str = Field(pattern=r"^[^:]{1,100}:\d{1,16}$")
    origen: str = Field(min_length=1)
    motivo: Literal["nueva_accion", "mensaje_nuevo"]
    tipo: Literal[
        "ENTREVISTA",
        "PRUEBA_TECNICA",
        "VERIFICACION",
        "OFERTA",
        "DOCUMENTOS",
        "MENSAJE_RECLUTADOR",
        "OTRO",
    ]
    remitente: str = Field(max_length=100)
    empresa: str = ""
    asunto: str = Field(max_length=120)
    pasos: list[str] = Field(min_length=1, max_length=3)
    enlace: str = Field(pattern=r"^https://mail\.google\.com/")
    fecha: str
    intentos: int = Field(default=0, ge=0)

    @field_validator("fecha")
    @classmethod
    def fecha_debe_tener_zona_horaria(cls, value: str) -> str:
        try:
            fecha = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("fecha debe ser ISO 8601") from exc
        if fecha.tzinfo is None or fecha.utcoffset() is None:
            raise ValueError("fecha debe incluir una zona horaria")
        return value
