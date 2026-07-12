import secrets
import string


def generate_password(length, use_digits, use_symbols):
    characters = string.ascii_letters

    if use_digits:
        characters += string.digits

    if use_symbols:
        characters += string.punctuation

    return "".join(secrets.choice(characters) for _ in range(length))


def ask_yes_no(prompt):
    return input(prompt).strip().lower().startswith("y")


def main():
    print("=== Генератор паролей ===")

    while True:
        try:
            length = int(input("Введите длину пароля: "))
            if length > 0:
                break
            print("Длина должна быть больше нуля.")
        except ValueError:
            print("Введите корректное целое число.")

    use_digits = ask_yes_no("Использовать цифры? (y/n): ")
    use_symbols = ask_yes_no("Использовать специальные символы? (y/n): ")

    password = generate_password(length, use_digits, use_symbols)

    print(f"\nВаш пароль:\n{password}")


if __name__ == "__main__":
    main()