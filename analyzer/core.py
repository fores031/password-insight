"""Ядро локального AI-анализатора надёжности пароля.

Модуль не выполняет сетевых вызовов. Его можно использовать из CLI, тестов
или напрямую из Python. Веб-интерфейс использует JS-порт этой же логики,
чтобы пароль вообще не покидал браузер.
"""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass, field

from .data import COMMON_PASSWORDS, DICTIONARY_WORDS, KEYBOARD_SEQUENCES

LEET_TRANSLATION = str.maketrans(
    {
        "4": "a",
        "3": "e",
        "1": "i",
        "0": "o",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
        "!": "i",
        "|": "l",
    }
)

SEVERITY_WEIGHT = {"low": 3, "medium": 6, "high": 12, "critical": 20}

BIT_PENALTY = {
    "common_password": 22,
    "keyboard_walk": 16,
    "sequence": 12,
    "repeated_chars": 8,
    "repeated_pattern": 10,
    "date_pattern": 6,
    "personal_info": 12,
    "dictionary_word": 7,
    "leet_only": 5,
    "too_short": 12,
    "single_class": 6,
    "no_digits": 3,
    "no_symbols": 2,
    "low_uniqueness": 4,
}

CHARSET_SIZES = {"lower": 26, "upper": 26, "digit": 10, "symbol": 32}


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    detail: str
    recommendation: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class AnalysisResult:
    length: int
    score: int
    rating: str
    rating_color: str
    entropy_bits: float
    effective_entropy_bits: float
    charset_size: int
    charset_classes: list[str]
    unique_ratio: float
    crack_time: str
    findings: list[Finding] = field(default_factory=list)
    positives: list[str] = field(default_factory=list)
    ai_summary: str = ""

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        return data


def _normalize(value: str) -> str:
    return value.lower().translate(LEET_TRANSLATION)


def _alnum(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value)


def _classes(password: str) -> list[str]:
    result: list[str] = []
    if any(c.islower() for c in password):
        result.append("lower")
    if any(c.isupper() for c in password):
        result.append("upper")
    if any(c.isdigit() for c in password):
        result.append("digit")
    if any(not c.isalnum() for c in password):
        result.append("symbol")
    return result


def _has_linear_sequence(text: str, alphabet: str, min_len: int = 3) -> bool:
    for i in range(len(alphabet) - min_len + 1):
        chunk = alphabet[i : i + min_len]
        if chunk in text or chunk[::-1] in text:
            return True
    return False


def _keyboard_hit(text: str) -> str | None:
    candidates = set(KEYBOARD_SEQUENCES)
    candidates.update(seq[::-1] for seq in KEYBOARD_SEQUENCES)
    for seq in sorted(candidates, key=len, reverse=True):
        if len(seq) >= 4 and seq in text:
            return seq
    return None


def _finding(
    fid: str,
    title: str,
    severity: str,
    detail: str,
    recommendation: str,
) -> Finding:
    return Finding(fid, title, severity, detail, recommendation)


def _rating(score: int) -> tuple[str, str]:
    if score < 20:
        return "Очень слабый", "#ef4444"
    if score < 40:
        return "Слабый", "#f97316"
    if score < 60:
        return "Средний", "#eab308"
    if score < 80:
        return "Надёжный", "#22c55e"
    return "Отличный", "#14b8a6"


def _human_time(seconds: float) -> str:
    if seconds < 1:
        return "мгновенно (< 1 сек)"
    units = (
        (31536000 * 1_000_000, "млн лет"),
        (31536000 * 1_000, "тыс. лет"),
        (31536000, "лет"),
        (86400, "сут"),
        (3600, "ч"),
        (60, "мин"),
        (1, "сек"),
    )
    for unit_seconds, label in units:
        if seconds >= unit_seconds:
            value = seconds / unit_seconds
            if value >= 100:
                return f"≈ {value:.0f} {label}"
            return f"≈ {value:.1f} {label}".replace(".0 ", " ")
    return "мгновенно"


def _crack_time(effective_entropy: float) -> str:
    # Консервативная модель: 10^10 попыток/сек (современный GPU в офлайне).
    if effective_entropy >= 90:
        return "практически невозможно (> 1 млрд лет)"
    seconds = (2 ** max(0.0, effective_entropy - 1)) / 10_000_000_000
    return _human_time(seconds)


def analyze(
    password: str,
    *,
    username: str = "",
    email: str = "",
    birth_year: str = "",
) -> AnalysisResult:
    """Провести полный локальный анализ пароля."""

    findings: list[Finding] = []
    positives: list[str] = []

    password = password or ""
    length = len(password)
    classes = _classes(password)
    normalized = _normalize(password)
    alnum = _alnum(normalized)
    lower = password.lower()

    # --- Базовые характеристики -----------------------------------------
    charset_size = sum(CHARSET_SIZES[c] for c in classes) or 1
    base_entropy = length * math.log2(charset_size) if length else 0.0
    unique_ratio = len(set(password)) / length if length else 0.0

    # --- Словарные атаки --------------------------------------------------
    common_hit: str | None = None
    word_hit: str | None = None
    for word in COMMON_PASSWORDS:
        normalized_word = _alnum(_normalize(word))
        if len(normalized_word) >= 4 and normalized_word in alnum:
            common_hit = word
            break

    if common_hit:
        findings.append(
            _finding(
                "common_password",
                "Пароль основан на часто используемой строке",
                "critical",
                f"Обнаружена основа «{common_hit}» из списка часто взламываемых паролей.",
                "Полностью замените основу на случайную последовательность.",
            )
        )
    else:
        for word in DICTIONARY_WORDS:
            if len(word) >= 3 and word in alnum:
                word_hit = word
                break
        if word_hit:
            findings.append(
                _finding(
                    "dictionary_word",
                    "Словарное слово в пароле",
                    "high",
                    f"Часть пароля совпадает со словом «{word_hit}». "
                    "Словарные атаки перебирают такие слова первыми.",
                    "Добавьте случайные символы или используйте фразу из "
                    "несвязанных слов.",
                )
            )

    leet_source = common_hit or word_hit or ""
    if (
        normalized != password.lower()
        and leet_source
        and any(c.isalpha() for c in leet_source)
    ):
        findings.append(
            _finding(
                "leet_only",
                "Leetspeak-замены",
                "medium",
                "Замены вида 4→a, 0→o, @→a хорошо известны взломщикам и почти "
                "не увеличивают энтропию.",
                "Не используйте предсказуемые замены как основную защиту.",
            )
        )

    # --- Шаблоны ввода ----------------------------------------------------
    walk = _keyboard_hit(lower)
    if walk:
        findings.append(
            _finding(
                "keyboard_walk",
                "Набор на клавиатуре",
                "high",
                f"Последовательность «{walk}» набирается соседними клавишами.",
                "Избегайте проходов по клавиатуре и последовательностей.",
            )
        )

    if _has_linear_sequence(alnum, "0123456789") or _has_linear_sequence(
        alnum, "abcdefghijklmnopqrstuvwxyz"
    ):
        findings.append(
            _finding(
                "sequence",
                "Возрастающая/убывающая последовательность",
                "medium",
                "Обнаружен фрагмент вида 123, 987, abc или cba.",
                "Разорвите последовательность случайными символами.",
            )
        )

    repeat = re.search(r"(.)\1{2,}", password)
    if repeat:
        findings.append(
            _finding(
                "repeated_chars",
                "Три и более одинаковых символов подряд",
                "medium",
                f"Символ «{repeat.group(1)}» повторяется подряд.",
                "Уберите длинные повторы.",
            )
        )

    pattern = re.search(r"(.{2,4})\1+", password)
    if pattern:
        findings.append(
            _finding(
                "repeated_pattern",
                "Повторяющийся блок",
                "medium",
                f"Блок «{pattern.group(1)}» повторяется в пароле.",
                "Используйте неповторяющиеся сегменты.",
            )
        )

    if re.search(r"(?<!\d)(?:19|20)\d{2}(?!\d)", password) or re.search(
        r"(?<!\d)(0?[1-9]|[12]\d|3[01])[.\-/](0?[1-9]|1[0-2])[.\-/](\d{2}|\d{4})(?!\d)",
        password,
    ):
        findings.append(
            _finding(
                "date_pattern",
                "Дата или год",
                "medium",
                "Пароль содержит год или дату — их легко связать с вашей личностью.",
                "Не используйте даты рождения и важные даты.",
            )
        )

    # --- Личные данные (только из полей, введённых пользователем) --------
    profile_values = [username, email.split("@")[0] if "@" in email else email, birth_year]
    personal_hit: str | None = None
    for value in profile_values:
        value = value.strip().lower()
        if len(value) >= 3 and value in lower:
            personal_hit = value
            break
    if personal_hit:
        findings.append(
            _finding(
                "personal_info",
                "Личные данные в пароле",
                "high",
                "Часть пароля совпадает с логином, email или годом рождения.",
                "Не включайте в пароль имя, логин и даты.",
            )
        )

    # --- Структура --------------------------------------------------------
    if length < 8:
        findings.append(
            _finding(
                "too_short",
                "Слишком короткий пароль",
                "critical",
                f"Длина {length} символов — этого недостаточно против перебора.",
                "Минимум 12–16 символов.",
            )
        )
    if len(classes) == 1:
        findings.append(
            _finding(
                "single_class",
                "Один класс символов",
                "high",
                "Используются только строчные, только заглавные или только цифры.",
                "Смешайте строчные, заглавные, цифры и специальные символы.",
            )
        )
    if "digit" not in classes:
        findings.append(
            _finding(
                "no_digits",
                "Нет цифр",
                "low",
                "В пароле отсутствуют цифры.",
                "Добавьте несколько случайных цифр.",
            )
        )
    if "symbol" not in classes:
        findings.append(
            _finding(
                "no_symbols",
                "Нет специальных символов",
                "low",
                "В пароле нет символов не из алфавита/цифр.",
                "Добавьте символы ! @ # % & * и т.п.",
            )
        )
    if length >= 6 and unique_ratio < 0.5:
        findings.append(
            _finding(
                "low_uniqueness",
                "Низкое разнообразие символов",
                "medium",
                "Много повторяющихся символов снижает эффективную энтропию.",
                "Увеличьте число разных символов.",
            )
        )

    # --- Положительные стороны -------------------------------------------
    if length >= 12:
        positives.append(f"Длина {length} символов (рекомендуется 12+)")
    if len(classes) == 4:
        positives.append("Использованы все четыре класса символов")
    if unique_ratio >= 0.8 and length >= 8:
        positives.append(f"Высокая плотность уникальных символов ({unique_ratio:.0%})")
    if not findings:
        positives.append("Не найдено словарных слов, дат и клавиатурных шаблонов")

    # --- Энтропия и оценка ------------------------------------------------
    penalty_bits = sum(BIT_PENALTY.get(f.id, 0) for f in findings)
    effective_entropy = max(1.0, base_entropy - penalty_bits)

    length_score = min(40.0, length * 2.5)
    class_score = {1: 0.0, 2: 10.0, 3: 18.0, 4: 25.0}.get(len(classes), 0.0)
    uniqueness_score = unique_ratio * 15.0
    randomness_score = min(20.0, effective_entropy / 2.0)

    raw_score = length_score + class_score + uniqueness_score + randomness_score
    raw_score -= sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in findings)
    if length >= 16:
        raw_score += 5
    if len(classes) == 4:
        raw_score += 5
    if unique_ratio >= 0.8 and length >= 8:
        raw_score += 3

    score = int(max(0, min(100, round(raw_score))))
    rating, color = _rating(score)

    if score >= 80:
        summary = (
            "Локальная модель считает пароль устойчивым: высокая энтропия, "
            "нет очевидных словарных основ и шаблонов ввода."
        )
    elif score >= 60:
        summary = (
            "Пароль достаточно надёжен, но модель нашла несколько слабых мест. "
            "Устраните замечания ниже, чтобы приблизиться к максимальной оценке."
        )
    elif score >= 40:
        summary = (
            "Пароль средней устойчивости. Есть шаблоны или словарные части, "
            "которые существенно облегчают подбор."
        )
    else:
        summary = (
            "Пароль уязвим: локальная модель обнаружила критичные шаблоны. "
            "Рекомендуется заменить его полностью."
        )

    return AnalysisResult(
        length=length,
        score=score,
        rating=rating,
        rating_color=color,
        entropy_bits=round(base_entropy, 1),
        effective_entropy_bits=round(effective_entropy, 1),
        charset_size=charset_size,
        charset_classes=classes,
        unique_ratio=round(unique_ratio, 3),
        crack_time=_crack_time(effective_entropy),
        findings=findings,
        positives=positives,
        ai_summary=summary,
    )


__all__ = ["analyze", "AnalysisResult", "Finding"]
