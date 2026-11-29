"""Терминальная версия анализатора. Пароль не отправляется никуда.

Запуск: python -m analyzer.cli
"""

from __future__ import annotations

import getpass

from .core import analyze


def main() -> None:
    print("=== Локальный AI-анализатор паролей ===")
    print("Пароль вводится с клавиатуры и не покидает этот процесс.\n")

    password = getpass.getpass("Пароль: ")
    username = input("Логин (необязательно): ").strip()
    email = input("Email (необязательно): ").strip()
    birth_year = input("Год рождения (необязательно): ").strip()

    result = analyze(
        password,
        username=username,
        email=email,
        birth_year=birth_year,
    )

    print("\n--- Результат ---")
    print(f"Оценка: {result.score}/100 ({result.rating})")
    print(f"Длина: {result.length}")
    print(f"Энтропия: {result.entropy_bits} бит (эффективная {result.effective_entropy_bits})")
    print(f"Время подбора: {result.crack_time}")
    print(f"Вердикт AI: {result.ai_summary}")

    if result.findings:
        print("\nУязвимости:")
        for item in result.findings:
            print(f"  [{item.severity.upper()}] {item.title}: {item.detail}")
            print(f"      → {item.recommendation}")

    if result.positives:
        print("\nСильные стороны:")
        for item in result.positives:
            print(f"  + {item}")


if __name__ == "__main__":
    main()
