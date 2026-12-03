"""Aplicación de tickets: OIDC (Authorization Code + PKCE S256) contra Keycloak,
validación de JWT con JWKS y autorización RBAC + propiedad en cada endpoint."""
import functools
import os
import re
import secrets
import time
from urllib.parse import urlencode

import requests
from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.flask_client import OAuth
from authlib.jose import JsonWebKey, JsonWebToken
from authlib.jose.errors import JoseError
from flask import (Flask, abort, g, jsonify, redirect, render_template,
                   request, session, url_for)
from werkzeug.exceptions import HTTPException, InternalServerError

from config import Config          # primero: carga .env
import rbac
import store

app = Flask(__name__)
app.config.from_object(Config)
store.init_db()

oauth = OAuth(app)
_kw = {"scope": "openid profile email", "code_challenge_method": "S256"}   # PKCE
if not Config.OIDC_CLIENT_SECRET:
    _kw["token_endpoint_auth_method"] = "none"          # cliente público + PKCE
oauth.register("keycloak", client_id=Config.OIDC_CLIENT_ID,
               client_secret=Config.OIDC_CLIENT_SECRET,
               server_metadata_url=Config.OIDC_METADATA_URL, client_kwargs=_kw)

PRIORIDADES = ("baja", "media", "alta", "critica")
ESTADOS = ("abierto", "en_proceso", "resuelto", "cerrado")
PUBLICOS = {"index", "login", "callback", "static", "logout"}   # el resto exige sesión/token Y @requiere
USER_RE = re.compile(r"^[a-z0-9.]{1,50}$")               # apellido.nombre
JWT = JsonWebToken(["RS256"])                            # lista cerrada: sin "none" ni HS*


def redirect_uri():
    """URL fija (PUBLIC_URL): no depende de la cabecera Host de la petición."""
    return Config.PUBLIC_URL + url_for("callback")


# ───────────────────────── Validación de tokens ─────────────────────────
_jwks = {"keys": None, "t": 0.0}


def jwks(forzar=False):
    """Claves públicas del IdP en caché 1 h; `forzar` recarga (rotación de claves) con antirrebote de 30 s."""
    edad = time.time() - _jwks["t"]
    if _jwks["keys"] is None or edad > 3600 or (forzar and edad > 30):
        meta = oauth.keycloak.load_server_metadata()
        r = requests.get(meta["jwks_uri"], timeout=5)
        r.raise_for_status()
        _jwks.update(keys=JsonWebKey.import_key_set(r.json()), t=time.time())
    return _jwks["keys"]


def _decodificar(raw, opciones):
    try:
        return JWT.decode(raw, jwks(), claims_options=opciones)
    except ValueError:                     # kid desconocido: posible rotación de claves
        return JWT.decode(raw, jwks(forzar=True), claims_options=opciones)


def validar_jwt(raw, audiencia, tipos, nonce=None):
    """Verifica firma (JWKS, RS256), iss, aud, exp, iat, sub, typ y —si se pide— nonce.
    Lanza JoseError/ValueError si algo falla."""
    meta = oauth.keycloak.load_server_metadata()
    claims = _decodificar(raw, {
        "iss": {"essential": True, "value": meta["issuer"]},
        "aud": {"essential": True, "values": [audiencia]},
        "exp": {"essential": True}, "iat": {"essential": True}, "sub": {"essential": True},
    })
    claims.validate(leeway=30)
    c = dict(claims)
    if c.get("typ") not in tipos:          # un ID token no sirve como access token (ni al revés)
        raise ValueError("tipo de token no válido")
    if nonce is not None and not secrets.compare_digest(str(c.get("nonce", "")), nonce):
        raise ValueError("nonce no coincide")
    return c


def validar_access(raw):
    c = validar_jwt(raw, Config.API_AUDIENCE, ("Bearer",))
    if c.get("azp") != Config.OIDC_CLIENT_ID:      # solo tokens emitidos a NUESTRO cliente
        raise ValueError("azp no permitido")
    return c


def validar_id(raw, nonce):
    return validar_jwt(raw, Config.OIDC_CLIENT_ID, ("ID",), nonce)


def roles_de(claims):
    roles = claims.get("roles") or claims.get("realm_access", {}).get("roles", [])
    return sorted(r for r in roles if r in rbac.ROLE_SCOPES)


def construir_principal(claims, via):
    roles = roles_de(claims)
    return {"sub": claims["sub"],
            "usuario": claims.get("preferred_username", claims["sub"]),
            "nombre": claims.get("name") or claims.get("preferred_username", ""),
            "roles": roles, "scopes": rbac.scopes_de(roles), "via": via}


def principal():
    """Identidad actual: Bearer validado o sesión creada tras el login OIDC."""
    if "p" in g:
        return g.p
    p = None
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        try:
            p = construir_principal(validar_access(auth[7:].strip()), "bearer")
        except (JoseError, ValueError, KeyError, TypeError, requests.RequestException):
            p = None
    elif "user" in session:
        u = session["user"]
        if u.get("exp", 0) > time.time():
            p = {**u, "scopes": rbac.scopes_de(u["roles"]), "via": "sesion"}
        else:
            store.retirar_idtoken(u.get("sid"))
            session.clear()
    g.p = p       # token válido pero sin rol conocido: identidad sin scopes → 403 en @requiere
    return g.p


def puede(*scopes):
    p = principal()
    return bool(p and set(scopes) & p["scopes"])


def auditar(accion, recurso="", resultado="ok", p=None):
    p = p or principal()
    store.audit(p["usuario"] if p else "anonimo", accion, recurso, resultado, request.remote_addr)


# ───────────────────────── Control de acceso ─────────────────────────
def denegar(code):
    if code == 401 and not request.path.startswith("/api/"):
        if request.method == "GET":
            session["next"] = request.full_path.rstrip("?")
        return redirect(url_for("login"))
    abort(code)


def requiere(*scopes):
    """El usuario debe tener AL MENOS UNO de los scopes indicados."""
    def deco(f):
        @functools.wraps(f)
        def w(*a, **k):
            p = principal()
            if not p:
                return denegar(401)
            if not set(scopes) & p["scopes"]:
                auditar("acceso_denegado", f"{request.method} {request.path}", "403")
                return denegar(403)
            return f(*a, **k)
        w.con_politica = True                  # marca: esta ruta declaró sus permisos
        return w
    return deco


@app.before_request
def guardia_global():
    ep = request.endpoint
    if ep not in PUBLICOS:
        if not principal():                                         # deny-by-default (1): sin identidad
            return denegar(401)
        vista = app.view_functions.get(ep)
        if vista is not None and not getattr(vista, "con_politica", False):
            abort(403, "Ruta sin política de acceso")               # deny-by-default (2): sin @requiere
    usa_bearer = request.headers.get("Authorization", "").startswith("Bearer ")
    if (request.method in ("POST", "PUT", "PATCH", "DELETE") and "user" in session
            and not usa_bearer):                                    # CSRF siempre que se use la cookie
        tok = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
        if not secrets.compare_digest(tok, session.get("csrf", "")):
            abort(400, "Token CSRF inválido")


@app.after_request
def cabeceras(r):
    r.headers["Content-Security-Policy"] = ("default-src 'self'; base-uri 'self'; "
                                            "frame-ancestors 'none'; object-src 'none'")
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "no-referrer"
    r.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    r.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.endpoint != "static":
        r.headers["Cache-Control"] = "no-store"
    return r


@app.context_processor
def contexto():
    return {"yo": principal(), "puede": puede, "csrf": session.get("csrf", "")}


@app.errorhandler(Exception)
def error(e):
    if not isinstance(e, HTTPException):
        app.logger.exception("Error no controlado")
        e = InternalServerError()                       # sin detalles internos al cliente
    if request.path.startswith("/api/"):
        resp = jsonify(error=e.name, detalle=e.description)
        resp.status_code = e.code
        if e.code == 401:
            resp.headers["WWW-Authenticate"] = 'Bearer realm="proyecto-accesos"'
        return resp
    return render_template("error.html", code=e.code, nombre=e.name, detalle=e.description), e.code


# ───────────────────────── Login / logout OIDC ─────────────────────────
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/login")
def login():
    # authorize_redirect genera state y code_challenge (S256); el nonce lo guardamos y lo verificamos nosotros
    session["oidc_nonce"] = secrets.token_urlsafe(16)
    return oauth.keycloak.authorize_redirect(redirect_uri(), nonce=session["oidc_nonce"])


@app.route("/callback")
def callback():
    nonce = session.pop("oidc_nonce", None)
    nxt = session.pop("next", None)
    try:
        if not nonce:
            raise ValueError("sin nonce de sesión")
        token = oauth.keycloak.authorize_access_token()    # valida state y code_verifier (PKCE); intercambia el code
        idc = validar_id(token["id_token"], nonce)          # firma JWKS, iss, aud, exp, nonce
        claims = validar_access(token["access_token"])      # firma JWKS, iss, aud(API), exp
        if idc["sub"] != claims["sub"]:
            raise ValueError("sub distinto entre ID token y access token")
    except (OAuthError, JoseError, KeyError, ValueError, TypeError, requests.RequestException) as e:
        app.logger.warning("Login OIDC rechazado: %s", type(e).__name__)
        auditar("login_fallido", "oidc", "401")
        abort(401, "No se pudo completar el inicio de sesión")
    p = construir_principal(claims, "sesion")
    if not p["roles"]:
        auditar("login_sin_rol", "oidc", "403", p)
        abort(403, "Tu cuenta no tiene un rol asignado en la aplicación")
    sid = secrets.token_urlsafe(24)
    store.guardar_idtoken(sid, token.get("id_token"), claims["exp"])
    session.clear()                                         # sesión nueva tras autenticar
    session.permanent = True
    session["user"] = {**{k: p[k] for k in ("sub", "usuario", "nombre", "roles")},
                       "exp": claims["exp"], "sid": sid}
    session["csrf"] = secrets.token_urlsafe(32)
    with store.conn() as c:
        c.execute("INSERT INTO perfiles VALUES(?,?,?,?,?,?) ON CONFLICT(sub) DO UPDATE SET "
                  "usuario=excluded.usuario, nombre=excluded.nombre, email=excluded.email, "
                  "roles=excluded.roles, ultimo_acceso=excluded.ultimo_acceso",
                  (p["sub"], p["usuario"], p["nombre"], claims.get("email"),
                   ",".join(p["roles"]), store.ahora()))
    auditar("login", "oidc", "ok", p)
    seguro = bool(nxt) and nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt
    return redirect(nxt if seguro else url_for("estadisticas_pagina"))


@app.post("/logout")
def logout():
    id_token = store.retirar_idtoken(session.get("user", {}).get("sid"))
    auditar("logout", "oidc")
    session.clear()                                         # cierra la sesión de la aplicación…
    meta = oauth.keycloak.load_server_metadata()            # …y la del IdP
    q = {"post_logout_redirect_uri": Config.PUBLIC_URL + url_for("index"),
         "client_id": Config.OIDC_CLIENT_ID}
    if id_token:
        q["id_token_hint"] = id_token
    return redirect(f"{meta['end_session_endpoint']}?{urlencode(q)}")


# ───────────────────────── Lógica de casos ─────────────────────────
def cuerpo_json():
    d = request.get_json(silent=True)
    if d is None:
        return {}
    if not isinstance(d, dict):
        abort(400, "El cuerpo debe ser un objeto JSON")
    return d


def limpio(data, campo, minimo, maximo):
    v = data.get(campo)
    v = v.strip() if isinstance(v, str) else ""
    if not minimo <= len(v) <= maximo:
        abort(400, f"'{campo}' debe tener entre {minimo} y {maximo} caracteres")
    return v


def obtener_caso(cid, p):
    """Devuelve el caso si el usuario puede verlo; si no, 404 (no revela existencia)."""
    with store.conn() as c:
        caso = c.execute("SELECT * FROM casos WHERE id=?", (cid,)).fetchone()
    if caso:
        if "casos:leer" in p["scopes"]:
            return dict(caso)
        if "casos:leer_propios" in p["scopes"] and caso["creador_sub"] == p["sub"]:
            return dict(caso)
    auditar("acceso_denegado", f"caso/{cid}", "404")
    abort(404, "Caso no encontrado")


def listar_casos(p):
    with store.conn() as c:
        if "casos:leer" in p["scopes"]:
            rows = c.execute("SELECT * FROM casos ORDER BY id DESC").fetchall()
        else:   # control por propiedad
            rows = c.execute("SELECT * FROM casos WHERE creador_sub=? ORDER BY id DESC", (p["sub"],)).fetchall()
    return [dict(r) for r in rows]


def crear_caso(p, d):
    titulo, desc = limpio(d, "titulo", 3, 120), limpio(d, "descripcion", 1, 2000)
    prioridad = d.get("prioridad", "media") if "casos:escribir" in p["scopes"] else "media"
    if prioridad not in PRIORIDADES:
        abort(400, "Prioridad no válida")
    with store.conn() as c:
        cur = c.execute("INSERT INTO casos(titulo,descripcion,prioridad,creador_sub,creador,creado,actualizado) "
                        "VALUES(?,?,?,?,?,?,?)",
                        (titulo, desc, prioridad, p["sub"], p["usuario"], store.ahora(), store.ahora()))
    auditar("caso_creado", f"caso/{cur.lastrowid}")
    return cur.lastrowid


def actualizar_caso(cid, p, d):
    caso = obtener_caso(cid, p)
    campos = {}
    if "casos:escribir" in p["scopes"]:
        if "titulo" in d: campos["titulo"] = limpio(d, "titulo", 3, 120)
        if "descripcion" in d: campos["descripcion"] = limpio(d, "descripcion", 1, 2000)
        if "estado" in d:
            if d["estado"] not in ESTADOS: abort(400, "Estado no válido")
            campos["estado"] = d["estado"]
        if "prioridad" in d:
            if d["prioridad"] not in PRIORIDADES: abort(400, "Prioridad no válida")
            campos["prioridad"] = d["prioridad"]
        if d.get("asignado"):
            if not USER_RE.match(str(d["asignado"])): abort(400, "Asignado no válido")
            campos["asignado"] = str(d["asignado"])
    elif ("casos:escribir_propios" in p["scopes"] and caso["creador_sub"] == p["sub"]
          and caso["estado"] == "abierto"):                       # «U limitado»
        if set(d) - {"titulo", "descripcion"}:
            auditar("acceso_denegado", f"caso/{cid}", "403 campos")
            abort(403, "Solo puedes modificar título y descripción")
        if "titulo" in d: campos["titulo"] = limpio(d, "titulo", 3, 120)
        if "descripcion" in d: campos["descripcion"] = limpio(d, "descripcion", 1, 2000)
    else:
        auditar("acceso_denegado", f"caso/{cid}", "403 update")
        abort(403, "No puedes modificar este caso")
    if not campos:
        abort(400, "Nada que actualizar")
    sets = ", ".join(f"{k}=?" for k in campos)          # claves de lista cerrada, no del cliente
    with store.conn() as c:
        c.execute(f"UPDATE casos SET {sets}, actualizado=? WHERE id=?", (*campos.values(), store.ahora(), cid))
    auditar("caso_actualizado", f"caso/{cid}")


def borrar_caso(cid, p):
    obtener_caso(cid, p)
    with store.conn() as c:
        c.execute("DELETE FROM casos WHERE id=?", (cid,))      # comentarios: ON DELETE CASCADE
    auditar("caso_borrado", f"caso/{cid}")


def comentarios_de(cid, p):
    obtener_caso(cid, p)
    with store.conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM comentarios WHERE caso_id=? ORDER BY id", (cid,))]


def comentar(cid, p, d):
    obtener_caso(cid, p)     # propios: solo en casos propios (si no, 404)
    texto = limpio(d, "texto", 1, 1000)
    with store.conn() as c:
        c.execute("INSERT INTO comentarios(caso_id,autor_sub,autor,texto,creado) VALUES(?,?,?,?,?)",
                  (cid, p["sub"], p["usuario"], texto, store.ahora()))
    auditar("comentario_creado", f"caso/{cid}")


def borrar_comentario(mid):
    with store.conn() as c:
        row = c.execute("SELECT caso_id FROM comentarios WHERE id=?", (mid,)).fetchone()
        if not row:
            abort(404, "Comentario no encontrado")
        c.execute("DELETE FROM comentarios WHERE id=?", (mid,))
    auditar("comentario_borrado", f"comentario/{mid}")
    return row["caso_id"]


def estadisticas(p):
    sc = p["scopes"]
    with store.conn() as c:
        if "estadisticas:leer" in sc:
            w, a, alcance = "", (), "global"
        elif "estadisticas:leer_propios" in sc:
            w, a, alcance = "WHERE creador_sub=?", (p["sub"],), "propios"
        else:   # públicos: solo totales agregados, sin detalle interno
            n = c.execute("SELECT COUNT(*) FROM casos").fetchone()[0]
            r = c.execute("SELECT COUNT(*) FROM casos WHERE estado IN ('resuelto','cerrado')").fetchone()[0]
            return {"alcance": "público", "total": n, "resueltos": r, "por_estado": {}, "por_prioridad": {}}
        total = c.execute(f"SELECT COUNT(*) FROM casos {w}", a).fetchone()[0]
        est = dict(c.execute(f"SELECT estado, COUNT(*) FROM casos {w} GROUP BY estado", a).fetchall())
        pri = dict(c.execute(f"SELECT prioridad, COUNT(*) FROM casos {w} GROUP BY prioridad", a).fetchall())
    return {"alcance": alcance, "total": total, "resueltos": est.get("resuelto", 0) + est.get("cerrado", 0),
            "por_estado": est, "por_prioridad": pri}


VALIDADORES_CONFIG = {
    "nombre_sistema": lambda v: 1 <= len(v) <= 60,
    "retencion_auditoria_dias": lambda v: v.isdigit() and 1 <= int(v) <= 3650,
    "max_intentos_login": lambda v: v.isdigit() and 3 <= int(v) <= 10,
}


def leer_config():
    with store.conn() as c:
        return dict(c.execute("SELECT clave, valor FROM config").fetchall())


def guardar_config(d):
    validos = leer_config()
    cambios = {}
    for k, v in d.items():
        if k not in validos:
            continue                                       # solo claves existentes
        v = str(v).strip()
        if not VALIDADORES_CONFIG.get(k, lambda _: False)(v):
            abort(400, f"Valor no válido para '{k}'")
        cambios[k] = v
    with store.conn() as c:
        c.executemany("UPDATE config SET valor=? WHERE clave=?", [(v, k) for k, v in cambios.items()])
    auditar("config_actualizada", ",".join(cambios))


def lista_auditoria():
    with store.conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM auditoria ORDER BY id DESC LIMIT 200")]


def lista_usuarios():
    with store.conn() as c:
        return [dict(r) for r in c.execute("SELECT usuario,nombre,email,roles,ultimo_acceso FROM perfiles ORDER BY usuario")]


# ───────────────────────── API JSON (Bearer o sesión) ─────────────────────────
@app.get("/api/casos")
@requiere("casos:leer", "casos:leer_propios")
def api_casos():
    return jsonify(listar_casos(principal()))


@app.post("/api/casos")
@requiere("casos:escribir", "casos:escribir_propios")
def api_casos_crear():
    return jsonify(id=crear_caso(principal(), cuerpo_json())), 201


@app.get("/api/casos/<int:cid>")
@requiere("casos:leer", "casos:leer_propios")
def api_caso(cid):
    return jsonify(obtener_caso(cid, principal()))


@app.put("/api/casos/<int:cid>")
@requiere("casos:escribir", "casos:escribir_propios")
def api_caso_put(cid):
    actualizar_caso(cid, principal(), cuerpo_json())
    return jsonify(ok=True)


@app.delete("/api/casos/<int:cid>")
@requiere("casos:borrar")
def api_caso_del(cid):
    borrar_caso(cid, principal())
    return "", 204


@app.get("/api/casos/<int:cid>/comentarios")
@requiere("comentarios:leer", "comentarios:leer_propios")
def api_coms(cid):
    return jsonify(comentarios_de(cid, principal()))


@app.post("/api/casos/<int:cid>/comentarios")
@requiere("comentarios:escribir", "comentarios:escribir_propios")
def api_coms_crear(cid):
    comentar(cid, principal(), cuerpo_json())
    return jsonify(ok=True), 201


@app.delete("/api/comentarios/<int:mid>")
@requiere("comentarios:borrar")
def api_com_del(mid):
    borrar_comentario(mid)
    return "", 204


@app.get("/api/usuarios")
@requiere("usuarios:leer", "usuarios:admin")
def api_usuarios():
    return jsonify(lista_usuarios())


@app.get("/api/estadisticas")
@requiere("estadisticas:leer", "estadisticas:leer_propios", "estadisticas:leer_publicos")
def api_stats():
    return jsonify(estadisticas(principal()))


@app.get("/api/auditoria")
@requiere("auditoria:leer")
def api_aud():
    return jsonify(lista_auditoria())


@app.get("/api/config")
@requiere("config:admin")
def api_config():
    return jsonify(leer_config())


@app.put("/api/config")
@requiere("config:admin")
def api_config_put():
    guardar_config(cuerpo_json())
    return jsonify(ok=True)


# ───────────────────────── Páginas web ─────────────────────────
# La interfaz solo oculta opciones por comodidad; la seguridad la dan los
# decoradores @requiere y las reglas de propiedad de arriba.
@app.get("/casos")
@requiere("casos:leer", "casos:leer_propios")
def casos():
    return render_template("casos.html", casos=listar_casos(principal()))


@app.route("/casos/nuevo", methods=["GET", "POST"])
@requiere("casos:escribir", "casos:escribir_propios")
def caso_nuevo():
    if request.method == "POST":
        return redirect(url_for("caso", cid=crear_caso(principal(), request.form)))
    return render_template("caso_nuevo.html", prioridades=PRIORIDADES)


@app.get("/casos/<int:cid>")
@requiere("casos:leer", "casos:leer_propios")
def caso(cid):
    p = principal()
    coms = comentarios_de(cid, p) if puede("comentarios:leer", "comentarios:leer_propios") else []
    return render_template("caso.html", caso=obtener_caso(cid, p), coms=coms,
                           estados=ESTADOS, prioridades=PRIORIDADES)


@app.post("/casos/<int:cid>/actualizar")
@requiere("casos:escribir", "casos:escribir_propios")
def caso_actualizar(cid):
    d = {k: v for k, v in request.form.items() if k != "csrf_token" and v != ""}
    actualizar_caso(cid, principal(), d)
    return redirect(url_for("caso", cid=cid))


@app.post("/casos/<int:cid>/borrar")
@requiere("casos:borrar")
def caso_borrar(cid):
    borrar_caso(cid, principal())
    return redirect(url_for("casos"))


@app.post("/casos/<int:cid>/comentarios")
@requiere("comentarios:escribir", "comentarios:escribir_propios")
def caso_comentar(cid):
    comentar(cid, principal(), request.form)
    return redirect(url_for("caso", cid=cid))


@app.post("/comentarios/<int:mid>/borrar")
@requiere("comentarios:borrar")
def comentario_borrar(mid):
    return redirect(url_for("caso", cid=borrar_comentario(mid)))


@app.get("/estadisticas")
@requiere("estadisticas:leer", "estadisticas:leer_propios", "estadisticas:leer_publicos")
def estadisticas_pagina():
    return render_template("estadisticas.html", s=estadisticas(principal()))


@app.get("/auditoria")
@requiere("auditoria:leer")
def auditoria():
    return render_template("auditoria.html", filas=lista_auditoria())


@app.get("/usuarios")
@requiere("usuarios:leer", "usuarios:admin")
def usuarios():
    return render_template("usuarios.html", filas=lista_usuarios())


@app.route("/config", methods=["GET", "POST"])
@requiere("config:admin")
def config_pagina():
    if request.method == "POST":
        guardar_config({k: v for k, v in request.form.items() if k != "csrf_token"})
        return redirect(url_for("config_pagina"))
    return render_template("config.html", cfg=leer_config())


if __name__ == "__main__":
    app.run(host=os.environ.get("APP_HOST", "localhost"),
            port=int(os.environ.get("APP_PORT", "5000")),
            ssl_context=(os.environ.get("TLS_CERT", "certs/localhost.pem"),
                         os.environ.get("TLS_KEY", "certs/localhost-key.pem")))
