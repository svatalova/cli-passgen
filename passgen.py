import random
import string


def generate_password(length, use_digits, use_symbols):
    characters = string.ascii_letters

    if use_digits:
        characters += string.digits

    if use_symbols:
        characters += string.punctuation

    password = ""

    for _ in range(length):
        password += random.choice(characters)

    return password


def main():
    print("=== Генератор паролей ===")

    length = int(input("Введите длину пароля: "))

    use_digits = input("Использовать цифры? (y/n): ").lower() == "y"
    use_symbols = input("Использовать специальные символы? (y/n): ").lower() == "y"

    password = generate_password(length, use_digits, use_symbols)

    print(f"\nВаш пароль:\n{password}")


if __name__ == "__main__":
    main()