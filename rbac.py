"""Matriz de roles → scopes (hoja «Scopes y justificación»).
Fuente de verdad en el BACKEND. Lo que diga la interfaz o el cliente no cuenta.
Denegar por defecto: un rol que no esté aquí no obtiene ningún scope."""

ROLE_SCOPES = {
    "ROL_ADMIN": {
        "usuarios:admin", "config:admin", "casos:leer", "casos:escribir",
        "casos:borrar", "comentarios:leer", "comentarios:escribir",
        "comentarios:borrar", "estadisticas:leer", "auditoria:leer",
    },
    "ROL_ANALISTA": {
        "usuarios:leer", "casos:leer", "casos:escribir",
        "comentarios:leer", "comentarios:escribir", "estadisticas:leer",
    },
    "ROL_AUDITOR": {
        "usuarios:leer", "casos:leer", "comentarios:leer",
        "estadisticas:leer", "auditoria:leer",
    },
    "ROL_USUARIO": {
        "casos:escribir_propios", "casos:leer_propios",
        "comentarios:escribir_propios", "comentarios:leer_propios",
        "estadisticas:leer_propios",
    },
    "ROL_INVITADO": {"estadisticas:leer_publicos"},
}


def scopes_de(roles):
    out = set()
    for r in roles:
        out |= ROLE_SCOPES.get(r, set())
    return out
