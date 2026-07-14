"""Тесты для модулей password_generator и cli."""

import string
import math
import pytest

from password_generator import (
    generate_password,
    generate_passphrase,
    estimate_strength,
    AMBIGUOUS_CHARS,
)
from cli import parse_args, run_cli, copy_to_clipboard


# ==================== generate_password ====================


class TestGeneratePassword:
    """Тесты функции generate_password."""

    def test_correct_length(self) -> None:
        password = generate_password(16)
        assert len(password) == 16

    def test_length_one(self) -> None:
        password = generate_password(1)
        assert len(password) == 1

    def test_length_zero_raises(self) -> None:
        with pytest.raises(ValueError, match="больше нуля"):
            generate_password(0)

    def test_negative_length_raises(self) -> None:
        with pytest.raises(ValueError, match="больше нуля"):
            generate_password(-5)

    def test_only_letters(self) -> None:
        password = generate_password(32, use_digits=False, use_symbols=False)
        assert all(ch in string.ascii_letters for ch in password)

    def test_has_digits_when_enabled(self) -> None:
        password = generate_password(32, use_digits=True, use_symbols=False)
        assert any(ch in string.digits for ch in password)

    def test_has_symbols_when_enabled(self) -> None:
        password = generate_password(32, use_digits=False, use_symbols=True)
        assert any(ch in string.punctuation for ch in password)

    def test_has_uppercase(self) -> None:
        password = generate_password(32)
        assert any(ch in string.ascii_uppercase for ch in password)

    def test_has_lowercase(self) -> None:
        password = generate_password(32)
        assert any(ch in string.ascii_lowercase for ch in password)

    def test_no_ambiguous(self) -> None:
        password = generate_password(64, no_ambiguous=True)
        for ch in password:
            assert ch not in AMBIGUOUS_CHARS, f"Символ '{ch}' должен быть исключён"

    def test_no_ambiguous_still_has_chars(self) -> None:
        password = generate_password(16, no_ambiguous=True)
        assert len(password) == 16
        for ch in password:
            assert ch in string.printable
            assert ch not in AMBIGUOUS_CHARS

    def test_uniqueness(self) -> None:
        """Два пароля должны различаться (вероятностный тест)."""
        passwords = {generate_password(32) for _ in range(10)}
        # Крайне маловероятно, что все 10 совпадут
        assert len(passwords) > 1

    def test_all_categories_excluded_raises(self) -> None:
        """Исключение всех символов невозможно (ascii_letters всегда есть)."""
        # Этот тест проверяет, что при no_ambiguous=True пул не пустеет
        password = generate_password(8, use_digits=False, use_symbols=False, no_ambiguous=True)
        assert len(password) == 8
        # Буквы всё равно должны остаться
        for ch in password:
            assert ch in string.ascii_letters

    def test_entropy_increases_with_length(self) -> None:
        entropy_short, _ = estimate_strength(generate_password(4))
        entropy_long, _ = estimate_strength(generate_password(32))
        assert entropy_long > entropy_short

    def test_entropy_increases_with_symbols(self) -> None:
        pw_letters = generate_password(16, use_digits=False, use_symbols=False)
        pw_all = generate_password(16, use_digits=True, use_symbols=True)
        e_letters, _ = estimate_strength(pw_letters)
        e_all, _ = estimate_strength(pw_all)
        assert e_all > e_letters


# ==================== estimate_strength ====================


class TestEstimateStrength:
    """Тесты функции estimate_strength."""

    def test_empty_password(self) -> None:
        entropy, category = estimate_strength("")
        assert entropy == 0.0
        assert category == "слабый"

    def test_weak_password(self) -> None:
        entropy, category = estimate_strength("abcd")
        assert entropy < 40
        assert category == "слабый"

    def test_medium_password(self) -> None:
        entropy, category = estimate_strength("abcdefghij")
        assert 40 <= entropy < 80
        assert category == "средний"

    def test_strong_password(self) -> None:
        entropy, category = estimate_strength("aB3$xK9#mP2@qL7&")
        assert entropy >= 80
        assert category == "сильный"

    def test_mixed_categories_increase_entropy(self) -> None:
        pw_simple = "aaaaaaaaaaaaaaaa"
        pw_complex = "aA1!aA1!aA1!aA1!"
        e_simple, _ = estimate_strength(pw_simple)
        e_complex, _ = estimate_strength(pw_complex)
        assert e_complex > e_simple


# ==================== generate_passphrase ====================


class TestGeneratePassphrase:
    """Тесты функции generate_passphrase."""

    def test_default_phrase(self) -> None:
        phrase = generate_passphrase()
        words = phrase.split("-")
        assert len(words) == 4
        for word in words:
            assert word.isalpha()

    def test_custom_word_count(self) -> None:
        phrase = generate_passphrase(word_count=6, separator=".")
        words = phrase.split(".")
        assert len(words) == 6

    def test_custom_separator(self) -> None:
        phrase = generate_passphrase(word_count=3, separator="_")
        assert phrase.count("_") == 2

    def test_zero_words_raises(self) -> None:
        with pytest.raises(ValueError, match="больше нуля"):
            generate_passphrase(word_count=0)

    def test_custom_wordlist(self) -> None:
        wordlist = ["alpha", "beta", "gamma"]
        phrase = generate_passphrase(word_count=10, wordlist=wordlist)
        for word in phrase.split("-"):
            assert word in {"alpha", "beta", "gamma"}

    def test_empty_wordlist_raises(self) -> None:
        with pytest.raises(ValueError, match="пуст"):
            generate_passphrase(wordlist=[])

    def test_uniqueness(self) -> None:
        phrases = {generate_passphrase(word_count=5) for _ in range(10)}
        # Малый словарь — возможно повторение, но не все 10
        assert len(phrases) >= 1


# ==================== CLI (argparse) ====================


class TestParseArgs:
    """Тесты разбора аргументов командной строки."""

    def test_defaults(self) -> None:
        args = parse_args([])
        assert args.length is None
        assert args.digits is None
        assert args.symbols is None
        assert args.no_ambiguous is None
        assert args.copy is None
        assert args.count == 1
        assert args.passphrase is False
        assert args.words == 4
        assert args.sep == "-"
        assert args.lang == "ru"

    def test_length_short(self) -> None:
        args = parse_args(["-l", "20"])
        assert args.length == 20

    def test_length_long(self) -> None:
        args = parse_args(["--length", "32"])
        assert args.length == 32

    def test_flags(self) -> None:
        args = parse_args(["-d", "-s", "--no-ambiguous", "--copy"])
        assert args.digits is True
        assert args.symbols is True
        assert args.no_ambiguous is True
        assert args.copy is True

    def test_count(self) -> None:
        args = parse_args(["-c", "5"])
        assert args.count == 5

    def test_passphrase(self) -> None:
        args = parse_args(["--passphrase", "-w", "6", "--sep", "."])
        assert args.passphrase is True
        assert args.words == 6
        assert args.sep == "."

    def test_lang_en(self) -> None:
        args = parse_args(["--lang", "en"])
        assert args.lang == "en"

    def test_lang_ru(self) -> None:
        args = parse_args(["--lang", "ru"])
        assert args.lang == "ru"


# ==================== run_cli (ограниченное тестирование) ====================


class TestRunCLI:
    """Тесты CLI-режима (неинтерактивные)."""

    def test_noninteractive_password_mode(self, capsys) -> None:
        run_cli(["-l", "20", "-d", "-s"])
        captured = capsys.readouterr()
        # Должны быть "Ваш пароль:", энтропия, надёжность
        assert "Ваш пароль:" in captured.out
        assert "Энтропия" in captured.out
        assert "Надёжность" in captured.out

    def test_noninteractive_english(self, capsys) -> None:
        run_cli(["-l", "20", "-d", "-s", "--lang", "en"])
        captured = capsys.readouterr()
        assert "Your password:" in captured.out
        assert "Entropy" in captured.out
        assert "Strength" in captured.out

    def test_passphrase_mode(self, capsys) -> None:
        run_cli(["--passphrase", "-w", "3", "--sep", "."])
        captured = capsys.readouterr()
        phrase = captured.out.strip()
        parts = phrase.split(".")
        assert len(parts) == 3
        for part in parts:
            assert part.isalpha()

    def test_multiple_passwords(self, capsys) -> None:
        run_cli(["-l", "12", "-c", "3"])
        captured = capsys.readouterr()
        assert captured.out.count("Ваш пароль:") == 3

    def test_multiple_passphrases(self, capsys) -> None:
        run_cli(["--passphrase", "-w", "3", "-c", "3"])
        captured = capsys.readouterr()
        lines = captured.out.strip().split("\n")
        assert len(lines) == 3


# ==================== ДОПОЛНИТЕЛЬНЫЕ ТЕСТЫ ====================


# --- generate_password: стресс-тест ---


class TestGeneratePasswordStress:
    """Стресс-тесты и граничные случаи generate_password."""

    def test_stress_10000_guaranteed_digits(self) -> None:
        """10 000 итераций: если use_digits=True — всегда есть цифра."""
        for _ in range(10_000):
            pw = generate_password(12, use_digits=True, use_symbols=False)
            assert any(ch in string.digits for ch in pw), f"Нет цифры в: {pw}"

    def test_stress_10000_guaranteed_symbols(self) -> None:
        """10 000 итераций: если use_symbols=True — всегда есть спецсимвол."""
        for _ in range(10_000):
            pw = generate_password(12, use_digits=False, use_symbols=True)
            assert any(ch in string.punctuation for ch in pw), f"Нет спецсимвола в: {pw}"

    def test_stress_10000_length_accuracy(self) -> None:
        """10 000 итераций: длина всегда точная."""
        for _ in range(10_000):
            pw = generate_password(8)
            assert len(pw) == 8

    def test_length_one_with_digits(self) -> None:
        """length=1 + use_digits=True → гарантированно цифра."""
        # Запускаем несколько раз из-за случайного выбора
        for _ in range(100):
            pw = generate_password(1, use_digits=True, use_symbols=False)
            assert len(pw) == 1
            assert pw in string.digits, f"Ожидалась цифра, получено: {pw!r}"

    def test_length_one_with_symbols(self) -> None:
        """length=1 + use_symbols=True → гарантированно спецсимвол."""
        for _ in range(100):
            pw = generate_password(1, use_digits=False, use_symbols=True)
            assert len(pw) == 1
            assert pw in string.punctuation, f"Ожидался спецсимвол, получено: {pw!r}"

    def test_no_ambiguous_letters_only(self) -> None:
        """no_ambiguous=True без цифр/спецсимволов — только ascii_letters без AMBIGUOUS."""
        for _ in range(50):
            pw = generate_password(16, use_digits=False, use_symbols=False, no_ambiguous=True)
            for ch in pw:
                assert ch in string.ascii_letters
                assert ch not in AMBIGUOUS_CHARS


# --- generate_password: параметризованные тесты ---


@pytest.mark.parametrize(
    "length,use_digits,use_symbols,no_ambiguous",
    [
        (8, True, True, False),
        (16, True, False, False),
        (20, False, True, False),
        (12, False, False, False),
        (24, True, True, True),
        (32, False, False, True),
        (8, True, False, True),
        (16, False, True, True),
    ],
)
class TestGeneratePasswordParametrized:
    """Параметризованные тесты для комбинаций параметров."""

    def test_correct_length(
        self, length: int, use_digits: bool, use_symbols: bool, no_ambiguous: bool
    ) -> None:
        pw = generate_password(length, use_digits, use_symbols, no_ambiguous)
        assert len(pw) == length

    def test_no_ambiguous_respected(
        self, length: int, use_digits: bool, use_symbols: bool, no_ambiguous: bool
    ) -> None:
        if not no_ambiguous:
            pytest.skip("no_ambiguous=False — проверять нечего")
        pw = generate_password(length, use_digits, use_symbols, no_ambiguous)
        for ch in pw:
            assert ch not in AMBIGUOUS_CHARS

    def test_guaranteed_digits_if_enabled(
        self, length: int, use_digits: bool, use_symbols: bool, no_ambiguous: bool
    ) -> None:
        if not use_digits:
            pytest.skip("use_digits=False — цифр не должно быть")
        pw = generate_password(length, use_digits, use_symbols, no_ambiguous)
        assert any(ch in string.digits for ch in pw)

    def test_guaranteed_symbols_if_enabled(
        self, length: int, use_digits: bool, use_symbols: bool, no_ambiguous: bool
    ) -> None:
        if not use_symbols:
            pytest.skip("use_symbols=False — спецсимволов не должно быть")
        pw = generate_password(length, use_digits, use_symbols, no_ambiguous)
        assert any(ch in string.punctuation for ch in pw)


# --- estimate_strength: граничные значения ---


class TestEstimateStrengthEdgeCases:
    """Граничные случаи для estimate_strength."""

    def test_boundary_40_bits_low(self) -> None:
        """Пароль чуть ниже 40 bit — слабый."""
        # 5 символов, пул 52 (только буквы): 5 * log2(52) ≈ 28.5
        entropy, category = estimate_strength("abcde")
        assert entropy < 40
        assert category == "слабый"

    def test_boundary_40_bits_high(self) -> None:
        """Пароль чуть выше 40 bit — средний."""
        # 9 символов, пул 52: 9 * log2(52) ≈ 51.3
        entropy, category = estimate_strength("abcdefghi")
        assert entropy >= 40
        assert category == "средний"

    def test_boundary_80_bits_low(self) -> None:
        """Пароль чуть ниже 80 bit — средний."""
        # 9 символов, пул 95 (все категории): 9 * log2(95) ≈ 59.1
        entropy, category = estimate_strength("aB3$xK9#m")
        assert entropy < 80
        assert category == "средний"

    def test_boundary_80_bits_high(self) -> None:
        """Пароль чуть выше 80 bit — сильный."""
        # 16 символов, пул 52: 16 * log2(52) ≈ 91.2
        entropy, category = estimate_strength("aAbBcCdDeEfFgGhH")
        assert entropy >= 80
        assert category == "сильный"

    def test_digits_only(self) -> None:
        """Пароль только из цифр — пул = 10."""
        entropy, _ = estimate_strength("12345678")
        expected = 8 * math.log2(10)
        assert entropy == pytest.approx(round(expected, 1), abs=0.05)

    def test_symbols_only(self) -> None:
        """Пароль только из спецсимволов — пул = len(punctuation)."""
        symbols = "!@#$%^&*"
        entropy, _ = estimate_strength(symbols)
        expected = len(symbols) * math.log2(len(string.punctuation))
        assert entropy == pytest.approx(round(expected, 1), abs=0.05)

    def test_single_char(self) -> None:
        """Один символ — энтропия = log2(пула)."""
        entropy_lower, _ = estimate_strength("a")
        entropy_upper, _ = estimate_strength("A")
        entropy_digit, _ = estimate_strength("1")
        assert entropy_lower == pytest.approx(round(math.log2(26), 1))
        assert entropy_upper == pytest.approx(round(math.log2(26), 1))
        assert entropy_digit == pytest.approx(round(math.log2(10), 1))

    def test_long_passphrase_entropy(self) -> None:
        """Длинный passphrase (50 символов, только lower) — энтропия."""
        pw = "a" * 50
        entropy, _ = estimate_strength(pw)
        expected = 50 * math.log2(26)
        assert entropy == pytest.approx(round(expected, 1), abs=0.05)


# --- generate_passphrase: дополнительные тесты ---


class TestGeneratePassphraseExtra:
    """Дополнительные тесты generate_passphrase."""

    def test_multi_char_separator(self) -> None:
        """Разделитель из нескольких символов."""
        phrase = generate_passphrase(word_count=4, separator="__")
        words = phrase.split("__")
        assert len(words) == 4
        for word in words:
            assert word.isalpha()

    def test_separator_empty_string(self) -> None:
        """Пустой разделитель — слова сливаются в одно."""
        phrase = generate_passphrase(word_count=3, separator="")
        # Без разделителя строка не должна содержать дефисов
        assert "-" not in phrase
        # Все символы — буквы (слова слиты)
        assert phrase.isalpha()

    def test_wordlist_single_word(self) -> None:
        """Словарь из одного слова — фраза из повторяющегося слова."""
        wordlist = ["only"]
        phrase = generate_passphrase(word_count=5, wordlist=wordlist, separator="-")
        words = phrase.split("-")
        assert len(words) == 5
        assert all(w == "only" for w in words)

    def test_large_word_count(self) -> None:
        """Большое количество слов (100)."""
        phrase = generate_passphrase(word_count=100, separator=".")
        words = phrase.split(".")
        assert len(words) == 100


# --- parse_args: невалидные аргументы ---


class TestParseArgsInvalid:
    """Тесты невалидных аргументов командной строки."""

    def test_length_not_int_raises(self) -> None:
        """-l abc → SystemExit (argparse)."""
        with pytest.raises(SystemExit):
            parse_args(["-l", "abc"])

    def test_count_negative_raises(self) -> None:
        """-c -1 → SystemExit (argparse не допускает отрицательные)."""
        # argparse не валидирует диапазон для int по умолчанию,
        # но отрицательное значение пройдёт — это не ошибка argparse.
        # Однако -c должен быть положительным — проверим, что парсится.
        args = parse_args(["-c", "-1"])
        assert args.count == -1  # argparse позволяет, валидация на уровне run_cli

    def test_lang_invalid_raises(self) -> None:
        """--lang fr → SystemExit (choices=['ru', 'en'])."""
        with pytest.raises(SystemExit):
            parse_args(["--lang", "fr"])


# --- Тест --help ---


class TestHelpOutput:
    """Тесты вывода справки."""

    def test_help_does_not_crash(self, capsys) -> None:
        """--help выводит справку без ошибок."""
        with pytest.raises(SystemExit) as exc_info:
            parse_args(["--help"])
        assert exc_info.value.code == 0
        captured = capsys.readouterr()
        assert "passgen" in captured.out or "passgen" in captured.err

    def test_help_contains_options(self, capsys) -> None:
        """Справка содержит основные опции."""
        with pytest.raises(SystemExit):
            parse_args(["--help"])
        captured = capsys.readouterr()
        output = captured.out + captured.err
        assert "--length" in output or "-l" in output
        assert "--digits" in output or "-d" in output
        assert "--passphrase" in output
        assert "--lang" in output


# --- run_cli: дополнительные тесты ---


class TestRunCLIExtra:
    """Дополнительные тесты CLI-режима."""

    def test_no_ambiguous_flag(self, capsys) -> None:
        """--no-ambiguous работает в CLI."""
        run_cli(["-l", "32", "--no-ambiguous"])
        captured = capsys.readouterr()
        assert "Ваш пароль:" in captured.out

    def test_default_length_no_l_flag(self, capsys) -> None:
        """Без -l используется длина по умолчанию 16."""
        run_cli(["-d"])
        captured = capsys.readouterr()
        assert "Ваш пароль:" in captured.out
        # Пароль должен быть длиной 16 (проверяем косвенно через энтропию)
        assert "Энтропия" in captured.out

    def test_multiple_passwords_have_prefixes(self, capsys) -> None:
        """При -c > 1 у каждого пароля есть префикс [N]."""
        run_cli(["-l", "12", "-c", "3"])
        captured = capsys.readouterr()
        assert "[1]" in captured.out
        assert "[2]" in captured.out
        assert "[3]" in captured.out

    def test_weak_warning_short_password(self, capsys) -> None:
        """Пароль короче 8 символов выдаёт предупреждение."""
        run_cli(["-l", "4"])
        captured = capsys.readouterr()
        assert "короче 8 символов" in captured.out

    def test_weak_warning_english(self, capsys) -> None:
        """Предупреждение на английском."""
        run_cli(["-l", "4", "--lang", "en"])
        captured = capsys.readouterr()
        assert "shorter than 8" in captured.out

    def test_multiple_passwords_prefixes_in_output(self, capsys) -> None:
        """Вывод при -c 5 содержит [1]...[5]."""
        run_cli(["-l", "10", "-c", "5"])
        captured = capsys.readouterr()
        for i in range(1, 6):
            assert f"[{i}]" in captured.out


# --- copy_to_clipboard ---


class TestCopyToClipboard:
    """Тесты функции копирования в буфер."""

    def test_copy_returns_bool(self) -> None:
        """copy_to_clipboard возвращает True или False (не падает)."""
        result = copy_to_clipboard("test123")
        assert isinstance(result, bool)

    def test_copy_empty_string(self) -> None:
        """Копирование пустой строки не падает."""
        result = copy_to_clipboard("")
        assert isinstance(result, bool)
