"""Точка входа для генератора паролей.

Запуск:
    python passgen.py              # интерактивный режим
    python passgen.py -l 16 -d -s  # неинтерактивный режим
"""

from cli import run_cli

if __name__ == "__main__":
    run_cli()