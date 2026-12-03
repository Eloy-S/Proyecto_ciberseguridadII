import os
import sys
import sqlite3
from pathlib import Path

def inspect_enviroment() -> None:
    """Muestra informacion del entorno de ejecucion."""

    print(f"Python: {sys.version}")
    print(f"Interpreter: {sys.executable}")
    print(f"Working directory: {Path.cwd()}")
    print(f"SQLite: {sqlite3.sqlite_version}")


if __name__ == "__main__":
    inspect_enviroment()