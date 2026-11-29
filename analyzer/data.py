"""Локальные словари и шаблоны для эвристического AI-анализатора.

Эти данные используются и Python-версией (CLI/тесты), и JS-версией в браузере.
Никакие внешние сервисы и API не вызываются.
"""

COMMON_PASSWORDS: tuple[str, ...] = (
    "123456", "password", "123456789", "12345678", "12345", "qwerty",
    "1234567", "password123", "123123", "1234567890", "admin", "admin123",
    "letmein", "welcome", "monkey", "football", "iloveyou", "abc123",
    "111111", "000000", "dragon", "sunshine", "princess", "baseball",
    "trustno1", "master", "hello", "freedom", "whatever", "qazwsx",
    "p@ssw0rd", "1q2w3e", "1q2w3e4r", "zaq12wsx", "qwertyuiop", "asdfghjkl",
    "zxcvbnm", "654321", "54321", "7777777", "666666", "555555",
    "121212", "112233", "123321", "123abc", "a123456", "pass123",
    "access", "shadow", "superman", "batman", "starwars", "michael",
    "jennifer", "jordan", "hunter", "buster", "soccer", "harley",
    "ranger", "daniel", "andrew", "tigger", "robert", "thomas", "hockey",
    "raspberry", "matthew", "joshua", "pepper", "ginger", "rainbow",
    "mustang", "sandbox", "cowboys", "parol", "administrator", "root",
    "guest", "user", "toor", "test", "test123", "secret", "secret123",
)

# Слова, которые часто становятся основой пароля. Проверяется входит ли слово
# в нормализованный пароль (после leetspeak-нормализации).
DICTIONARY_WORDS: tuple[str, ...] = (
    "panda", "raketa", "rocket", "password", "admin", "administrator",
    "user", "guest", "root", "welcome", "hello", "dragon", "sunshine",
    "princess", "monkey", "football", "baseball", "hockey", "soccer",
    "master", "love", "lovely", "summer", "winter", "spring", "autumn",
    "birthday", "company", "moskva", "spb", "guitar", "music", "movie",
    "cat", "dog", "bird", "fish", "sun", "moon", "star", "sky", "sea",
    "tiger", "lion", "bear", "wolf", "friends", "family", "school",
    "college", "university", "work", "team", "code", "python", "linux",
)

KEYBOARD_SEQUENCES: tuple[str, ...] = (
    "qwerty", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
    "1q2w3e4r", "1qaz2wsx", "zaq12wsx", "qazwsx", "asdf", "zxcv",
    "lkjhgfdsa", "poiuytrewq", "mnbvcxz", "0987654321", "qwerty123",
    "1q2w3e", "qwe123", "asd123", "zxc123", "147258369", "258369",
    "1234", "12345", "123456", "4321", "54321", "0123", "3210",
)
