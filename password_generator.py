"""Модуль генерации паролей."""

import secrets
import string
from typing import List


# Символы, которые легко перепутать визуально
AMBIGUOUS_CHARS: str = "0Oo1Il2Z5S8B"


def _get_characters(
    use_digits: bool = True,
    use_symbols: bool = True,
    no_ambiguous: bool = False,
) -> str:
    """Возвращает строку допустимых символов для генерации пароля.

    Args:
        use_digits: Включать ли цифры (0-9).
        use_symbols: Включать ли спецсимволы (!@#$...).
        no_ambiguous: Исключать ли визуально похожие символы.

    Returns:
        Строка символов, из которых будет составлен пароль.
    """
    characters: str = string.ascii_letters

    if use_digits:
        characters += string.digits

    if use_symbols:
        characters += string.punctuation

    if no_ambiguous:
        characters = "".join(ch for ch in characters if ch not in AMBIGUOUS_CHARS)

    return characters


def _ensure_categories(
    password_list: List[str],
    length: int,
    use_digits: bool,
    use_symbols: bool,
    no_ambiguous: bool,
) -> List[str]:
    """Гарантирует наличие хотя бы одного символа из каждой выбранной категории.

    Args:
        password_list: Текущий список символов пароля.
        length: Длина пароля.
        use_digits: Включены ли цифры.
        use_symbols: Включены ли спецсимволы.
        no_ambiguous: Исключены ли похожие символы.

    Returns:
        Список символов с гарантированным присутствием всех категорий.
    """
    if use_digits:
        digits_pool = string.digits
        if no_ambiguous:
            digits_pool = "".join(ch for ch in digits_pool if ch not in AMBIGUOUS_CHARS)
        if digits_pool and not any(ch in digits_pool for ch in password_list):
            password_list[secrets.randbelow(length)] = secrets.choice(digits_pool)

    if use_symbols:
        symbols_pool = string.punctuation
        if no_ambiguous:
            symbols_pool = "".join(
                ch for ch in symbols_pool if ch not in AMBIGUOUS_CHARS
            )
        if symbols_pool and not any(ch in symbols_pool for ch in password_list):
            password_list[secrets.randbelow(length)] = secrets.choice(symbols_pool)

    # Строчные и заглавные буквы гарантированы, так как string.ascii_letters
    # всегда содержит и те и другие, а characters всегда включает ascii_letters
    return password_list


def generate_password(
    length: int,
    use_digits: bool = True,
    use_symbols: bool = True,
    no_ambiguous: bool = False,
) -> str:
    """Генерирует криптографически стойкий пароль.

    Args:
        length: Длина пароля (должна быть > 0).
        use_digits: Включать ли цифры.
        use_symbols: Включать ли спецсимволы.
        no_ambiguous: Исключать ли визуально похожие символы.

    Returns:
        Сгенерированный пароль.

    Raises:
        ValueError: Если length <= 0 или пул символов пуст.
    """
    if length <= 0:
        raise ValueError("Длина пароля должна быть больше нуля.")

    characters: str = _get_characters(use_digits, use_symbols, no_ambiguous)

    if not characters:
        raise ValueError(
            "Не из чего генерировать пароль: все категории символов исключены."
        )

    password_list: List[str] = [
        secrets.choice(characters) for _ in range(length)
    ]

    password_list = _ensure_categories(
        password_list, length, use_digits, use_symbols, no_ambiguous
    )

    # Перемешиваем для случайного расположения гарантированных символов
    # (secrets.randbelow используется для безопасного перемешивания)
    for i in range(length - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        password_list[i], password_list[j] = password_list[j], password_list[i]

    return "".join(password_list)


def generate_passphrase(
    word_count: int = 4,
    separator: str = "-",
    wordlist: List[str] | None = None,
) -> str:
    """Генерирует кодовую фразу из случайных слов.

    Args:
        word_count: Количество слов в фразе.
        separator: Разделитель между словами.
        wordlist: Пользовательский список слов. Если None, используется
                  встроенный небольшой словарь.

    Returns:
        Кодовая фраза, например: "correct-horse-battery-staple".

    Raises:
        ValueError: Если word_count <= 0 или wordlist пуст.
    """
    if word_count <= 0:
        raise ValueError("Количество слов должно быть больше нуля.")

    # Встроенный словарь из коротких, легко запоминающихся английских слов
    default_wordlist: List[str] = [
        "apple", "bridge", "cloud", "dance", "eagle", "flame", "grape",
        "horse", "index", "jazz", "kite", "lemon", "moon", "north",
        "ocean", "piano", "queen", "river", "storm", "table", "ultra",
        "vivid", "water", "xenon", "yacht", "zebra", "amber", "blaze",
        "crisp", "delta", "ember", "frost", "globe", "haven", "iris",
        "jade", "knock", "lunar", "maple", "noble", "olive", "prism",
        "quartz", "raven", "silk", "tulip", "umber", "valve", "woven",
    ]

    words: List[str] = wordlist if wordlist is not None else default_wordlist

    if not words:
        raise ValueError("Список слов пуст.")

    chosen: List[str] = [secrets.choice(words) for _ in range(word_count)]
    return separator.join(chosen)


def estimate_strength(password: str) -> tuple[float, str]:
    """Оценивает надёжность пароля в битах энтропии.

    Args:
        password: Пароль для оценки.

    Returns:
        Кортеж (энтропия_в_битах, категория), где категория —
        'слабый', 'средний' или 'сильный'.
    """
    if not password:
        return 0.0, "слабый"

    # Определяем размер пула символов на основе состава пароля
    pool_size: int = 0
    has_lower: bool = any(ch in string.ascii_lowercase for ch in password)
    has_upper: bool = any(ch in string.ascii_uppercase for ch in password)
    has_digits: bool = any(ch in string.digits for ch in password)
    has_symbols: bool = any(ch in string.punctuation for ch in password)

    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digits:
        pool_size += 10
    if has_symbols:
        pool_size += len(string.punctuation)

    # Энтропия = log2(pool_size^length) = length * log2(pool_size)
    import math

    if pool_size <= 1:
        entropy: float = 0.0
    else:
        entropy = len(password) * math.log2(pool_size)

    # Категории надёжности
    if entropy < 40:
        category: str = "слабый"
    elif entropy < 80:
        category = "средний"
    else:
        category = "сильный"

    return round(entropy, 1), category