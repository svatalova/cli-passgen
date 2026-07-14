"""CLI-модуль: argparse + интерактивный режим."""

import argparse
import sys
from typing import NoReturn

from password_generator import (
    generate_password,
    generate_passphrase,
    estimate_strength,
)


# --------------- локализация ---------------

MESSAGES = {
    "ru": {
        "title": "=== Генератор паролей ===",
        "ask_length": "Введите длину пароля: ",
        "length_positive": "Длина должна быть больше нуля.",
        "length_int": "Введите корректное целое число.",
        "ask_digits": "Использовать цифры? (y/n): ",
        "ask_symbols": "Использовать специальные символы? (y/n): ",
        "ask_ambiguous": "Исключить визуально похожие символы? (y/n): ",
        "ask_copy": "Скопировать в буфер обмена? (y/n): ",
        "your_password": "Ваш пароль:",
        "strength_label": "Надёжность",
        "entropy_label": "Энтропия",
        "weak_warning": "⚠ Внимание: пароль короче 8 символов — считается слабым.",
        "copy_ok": "Пароль скопирован в буфер обмена.",
        "copy_fail": "Не удалось скопировать в буфер обмена.",
        "passphrase_mode": "=== Режим кодовой фразы ===",
    },
    "en": {
        "title": "=== Password Generator ===",
        "ask_length": "Enter password length: ",
        "length_positive": "Length must be greater than zero.",
        "length_int": "Please enter a valid integer.",
        "ask_digits": "Include digits? (y/n): ",
        "ask_symbols": "Include special symbols? (y/n): ",
        "ask_ambiguous": "Exclude visually similar characters? (y/n): ",
        "ask_copy": "Copy to clipboard? (y/n): ",
        "your_password": "Your password:",
        "strength_label": "Strength",
        "entropy_label": "Entropy",
        "weak_warning": "⚠ Warning: password shorter than 8 characters is considered weak.",
        "copy_ok": "Password copied to clipboard.",
        "copy_fail": "Failed to copy to clipboard.",
        "passphrase_mode": "=== Passphrase Mode ===",
    },
}


def _(key: str, lang: str = "ru") -> str:
    """Возвращает локализованную строку."""
    return MESSAGES.get(lang, MESSAGES["ru"]).get(key, key)


def ask_yes_no(prompt: str) -> bool:
    """Запрашивает у пользователя ответ да/нет."""
    return input(prompt).strip().lower().startswith("y")


def copy_to_clipboard(text: str) -> bool:
    """Копирует текст в буфер обмена.

    Returns:
        True, если копирование успешно, иначе False.
    """
    try:
        import pyperclip

        pyperclip.copy(text)
        return True
    except ImportError:
        pass

    # Fallback: попробовать через subprocess (Windows)
    import subprocess

    try:
        subprocess.run(
            ["clip"],
            input=text.encode("utf-8"),
            shell=True,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return True
    except (subprocess.CalledProcessError, FileNotFoundError):
        pass

    # macOS / Linux fallback
    import shutil

    for tool in ["pbcopy", "xclip", "wl-copy"]:
        if shutil.which(tool):
            try:
                subprocess.run(
                    [tool],
                    input=text.encode("utf-8"),
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return True
            except subprocess.CalledProcessError:
                continue

    return False


def display_password_result(
    password: str, show_password: bool = True, lang: str = "ru"
) -> None:
    """Выводит результат генерации пароля: сам пароль и оценку надёжности.

    Args:
        password: Сгенерированный пароль.
        show_password: Печатать ли пароль в консоль.
        lang: Язык вывода ('ru' или 'en').
    """
    entropy, category = estimate_strength(password)

    if show_password:
        print(f"\n{_('your_password', lang)}\n{password}")

    print(f"{_('entropy_label', lang)}: {entropy} bit")
    print(f"{_('strength_label', lang)}: {category}")

    if len(password) < 8:
        print(_("weak_warning", lang))


def copy_password_action(password: str, show_password: bool, lang: str = "ru") -> None:
    """Пытается скопировать пароль в буфер обмена.

    Args:
        password: Пароль для копирования.
        show_password: Печатать ли пароль в консоль.
        lang: Язык вывода.
    """
    if copy_to_clipboard(password):
        print(_("copy_ok", lang))
    else:
        print(_("copy_fail", lang))
        if not show_password:
            # Если пароль не был показан, а копирование не удалось — показываем
            print(f"\n{_('your_password', lang)}\n{password}")


def interactive_mode(lang: str = "ru") -> None:
    """Интерактивный режим генерации пароля (вопросы-ответы).

    Args:
        lang: Язык вывода.
    """
    print(_("title", lang))

    # --- длина ---
    while True:
        try:
            length = int(input(_("ask_length", lang)))
            if length > 0:
                break
            print(_("length_positive", lang))
        except ValueError:
            print(_("length_int", lang))

    use_digits = ask_yes_no(_("ask_digits", lang))
    use_symbols = ask_yes_no(_("ask_symbols", lang))
    no_ambiguous = ask_yes_no(_("ask_ambiguous", lang))
    do_copy = ask_yes_no(_("ask_copy", lang))

    password = generate_password(length, use_digits, use_symbols, no_ambiguous)

    # При копировании пароль не показываем (безопасность)
    show_password = not do_copy
    display_password_result(password, show_password=show_password, lang=lang)

    if do_copy:
        copy_password_action(password, show_password=False, lang=lang)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Настраивает argparse и разбирает аргументы командной строки.

    Args:
        argv: Список аргументов (для тестирования). По умолчанию sys.argv[1:].

    Returns:
        Разобранные аргументы.
    """
    parser = argparse.ArgumentParser(
        description="Генератор криптографически стойких паролей / Passphrase generator.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Примеры:\n"
            "  passgen                          # интерактивный режим\n"
            "  passgen -l 16 -d -s              # пароль 16 символов с цифрами и спецсимволами\n"
            "  passgen -l 20 -d -s -c 5         # 5 паролей по 20 символов\n"
            "  passgen -l 20 -d -s --no-ambiguous  # без похожих символов\n"
            "  passgen -l 16 -d -s --copy       # скопировать в буфер (без вывода)\n"
            "  passgen --passphrase -w 5        # кодовая фраза из 5 слов\n"
            "  passgen --lang en                # английский язык"
        ),
    )

    parser.add_argument(
        "-l",
        "--length",
        type=int,
        default=None,
        help="Длина пароля (по умолчанию: запрашивается интерактивно).",
    )
    parser.add_argument(
        "-d",
        "--digits",
        action="store_true",
        default=None,
        help="Включить цифры.",
    )
    parser.add_argument(
        "-s",
        "--symbols",
        action="store_true",
        default=None,
        help="Включить специальные символы.",
    )
    parser.add_argument(
        "--no-ambiguous",
        action="store_true",
        default=None,
        help="Исключить визуально похожие символы (0Oo1Il2Z5S8B).",
    )
    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=1,
        help="Количество генерируемых паролей (по умолчанию: 1).",
    )
    parser.add_argument(
        "--copy",
        action="store_true",
        default=None,
        help="Скопировать пароль в буфер обмена (не выводить в консоль).",
    )
    parser.add_argument(
        "--passphrase",
        action="store_true",
        default=False,
        help="Режим кодовой фразы из случайных слов.",
    )
    parser.add_argument(
        "-w",
        "--words",
        type=int,
        default=4,
        help="Количество слов в кодовой фразе (по умолчанию: 4).",
    )
    parser.add_argument(
        "--sep",
        type=str,
        default="-",
        help="Разделитель слов в кодовой фразе (по умолчанию: '-').",
    )
    parser.add_argument(
        "--lang",
        choices=["ru", "en"],
        default="ru",
        help="Язык интерфейса (по умолчанию: ru).",
    )

    return parser.parse_args(argv)


def run_cli(argv: list[str] | None = None) -> None:
    """Главная точка входа CLI.

    Определяет, какой режим запустить: интерактивный или на основе аргументов.

    Args:
        argv: Аргументы командной строки (для тестирования).
    """
    args = parse_args(argv)

    # Если не передано ни одного значимого аргумента — интерактивный режим
    has_cli_args = any(
        getattr(args, attr) is not None
        for attr in ("length", "digits", "symbols", "no_ambiguous", "copy")
    )
    # passphrase не считается «неинтерактивным» флагом, если не указан явно

    is_passphrase = args.passphrase
    is_explicit_passphrase = is_passphrase

    # Проверяем, был ли явно передан --passphrase
    if argv is not None:
        is_explicit_passphrase = "--passphrase" in argv
    else:
        is_explicit_passphrase = "--passphrase" in sys.argv

    if not has_cli_args and not is_explicit_passphrase:
        interactive_mode(lang=args.lang)
        return

    # --- Неинтерактивный режим ---

    if is_passphrase:
        # Режим passphrase
        for i in range(args.count):
            phrase = generate_passphrase(word_count=args.words, separator=args.sep)
            print(phrase)
        return

    # Режим генерации паролей
    length = args.length if args.length is not None else 16
    use_digits = args.digits if args.digits is not None else True
    use_symbols = args.symbols if args.symbols is not None else False
    no_ambiguous = args.no_ambiguous if args.no_ambiguous is not None else False
    do_copy = args.copy if args.copy is not None else False

    passwords = [
        generate_password(length, use_digits, use_symbols, no_ambiguous)
        for _ in range(args.count)
    ]

    for i, password in enumerate(passwords):
        if args.count > 1:
            print(f"[{i + 1}] ", end="")

        show = not do_copy
        display_password_result(password, show_password=show, lang=args.lang)
        if i < len(passwords) - 1:
            print()

    if do_copy and len(passwords) == 1:
        copy_password_action(passwords[0], show_password=False, lang=args.lang)
    elif do_copy and len(passwords) > 1:
        # Копируем все пароли, по одному на строку
        all_passwords = "\n".join(passwords)
        if copy_to_clipboard(all_passwords):
            print(_("copy_ok", args.lang))
        else:
            print(_("copy_fail", args.lang))