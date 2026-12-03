import os
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone

import config   # carga .env antes de leer DB_PATH


def db_path():
    p = os.environ.get("DB_PATH") or "tickets.db"
    return p if os.path.isabs(p) else os.path.join(config.BASE_DIR, p)


@contextmanager
def conn():
    """Conexión con commit/rollback automático y cierre garantizado."""
    c = sqlite3.connect(db_path(), timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


def ahora():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def init_db():
    with conn() as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript("""
        CREATE TABLE IF NOT EXISTS casos(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            titulo TEXT NOT NULL, descripcion TEXT NOT NULL,
            estado TEXT NOT NULL DEFAULT 'abierto',
            prioridad TEXT NOT NULL DEFAULT 'media',
            asignado TEXT, creador_sub TEXT NOT NULL, creador TEXT NOT NULL,
            creado TEXT NOT NULL, actualizado TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS ix_casos_creador ON casos(creador_sub);
        CREATE TABLE IF NOT EXISTS comentarios(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            caso_id INTEGER NOT NULL REFERENCES casos(id) ON DELETE CASCADE,
            autor_sub TEXT NOT NULL, autor TEXT NOT NULL,
            texto TEXT NOT NULL, creado TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS auditoria(
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
            usuario TEXT NOT NULL, accion TEXT NOT NULL, recurso TEXT,
            resultado TEXT NOT NULL, ip TEXT);
        CREATE TABLE IF NOT EXISTS perfiles(
            sub TEXT PRIMARY KEY, usuario TEXT NOT NULL, nombre TEXT,
            email TEXT, roles TEXT, ultimo_acceso TEXT);
        CREATE TABLE IF NOT EXISTS config(clave TEXT PRIMARY KEY, valor TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sesiones_idp(
            sid TEXT PRIMARY KEY, id_token TEXT NOT NULL, exp INTEGER NOT NULL);
        """)
        c.executemany("INSERT OR IGNORE INTO config VALUES(?,?)", [
            ("nombre_sistema", "Sistema de Tickets"),
            ("retencion_auditoria_dias", "90"),
            ("max_intentos_login", "5"),
        ])


def audit(usuario, accion, recurso, resultado, ip):
    with conn() as c:
        c.execute("INSERT INTO auditoria(ts,usuario,accion,recurso,resultado,ip) VALUES(?,?,?,?,?,?)",
                  (ahora(), str(usuario)[:80], accion, str(recurso or "")[:200], str(resultado)[:80], ip))


# El id_token (necesario para el logout en el IdP) se guarda en el servidor:
# así la cookie de sesión de Flask queda pequeña y no expone el token al navegador.
def guardar_idtoken(sid, id_token, exp):
    with conn() as c:
        c.execute("DELETE FROM sesiones_idp WHERE exp < ?", (int(time.time()),))
        c.execute("INSERT OR REPLACE INTO sesiones_idp VALUES(?,?,?)", (sid, id_token or "", int(exp)))


def retirar_idtoken(sid):
    if not sid:
        return None
    with conn() as c:
        row = c.execute("SELECT id_token FROM sesiones_idp WHERE sid=?", (sid,)).fetchone()
        c.execute("DELETE FROM sesiones_idp WHERE sid=?", (sid,))
    return (row["id_token"] or None) if row else None
