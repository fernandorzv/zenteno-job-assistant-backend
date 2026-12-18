from app.modelos import Evento


def procesar(evento: Evento) -> tuple[int, dict[str, str]]:
    return 200, {"resultado": "pendiente"}
