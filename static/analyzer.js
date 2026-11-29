/*
 * Локальная AI-модель анализа пароля.
 * Полная копия логики analyzer/core.py, но выполняется в браузере.
 * Никаких fetch / XHR / WebSocket / sendBeacon — только вычисления.
 */
(function () {
  "use strict";

  var COMMON_PASSWORDS = [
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
    "guest", "user", "toor", "test", "test123", "secret", "secret123"
  ];

  var DICTIONARY_WORDS = [
    "panda", "raketa", "rocket", "password", "admin", "administrator",
    "user", "guest", "root", "welcome", "hello", "dragon", "sunshine",
    "princess", "monkey", "football", "baseball", "hockey", "soccer",
    "master", "love", "lovely", "summer", "winter", "spring", "autumn",
    "birthday", "company", "moskva", "spb", "guitar", "music", "movie",
    "cat", "dog", "bird", "fish", "sun", "moon", "star", "sky", "sea",
    "tiger", "lion", "bear", "wolf", "friends", "family", "school",
    "college", "university", "work", "team", "code", "python", "linux"
  ];

  var KEYBOARD_SEQUENCES = [
    "qwerty", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
    "1q2w3e4r", "1qaz2wsx", "zaq12wsx", "qazwsx", "asdf", "zxcv",
    "lkjhgfdsa", "poiuytrewq", "mnbvcxz", "0987654321", "qwerty123",
    "1q2w3e", "qwe123", "asd123", "zxc123", "147258369", "258369",
    "1234", "12345", "123456", "4321", "54321", "0123", "3210"
  ];

  var LEET = {
    "4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t",
    "8": "b", "@": "a", "$": "s", "!": "i", "|": "l"
  };

  var SEVERITY_WEIGHT = { low: 3, medium: 6, high: 12, critical: 20 };

  var BIT_PENALTY = {
    common_password: 22,
    keyboard_walk: 16,
    sequence: 12,
    repeated_chars: 8,
    repeated_pattern: 10,
    date_pattern: 6,
    personal_info: 12,
    dictionary_word: 7,
    leet_only: 5,
    too_short: 12,
    single_class: 6,
    no_digits: 3,
    no_symbols: 2,
    low_uniqueness: 4
  };

  var CHARSET_SIZES = { lower: 26, upper: 26, digit: 10, symbol: 32 };

  function normalize(value) {
    return value.toLowerCase().replace(/[430178@$!|]/g, function (ch) {
      return LEET[ch];
    });
  }

  function alnum(value) {
    return value.replace(/[^a-z0-9]/g, "");
  }

  function classesOf(password) {
    var result = [];
    if (/[a-z]/.test(password)) result.push("lower");
    if (/[A-Z]/.test(password)) result.push("upper");
    if (/[0-9]/.test(password)) result.push("digit");
    if (/[^A-Za-z0-9]/.test(password)) result.push("symbol");
    return result;
  }

  function hasLinearSequence(text, alphabet) {
    for (var i = 0; i <= alphabet.length - 3; i++) {
      var chunk = alphabet.slice(i, i + 3);
      if (text.indexOf(chunk) !== -1 || text.indexOf(reverse(chunk)) !== -1) return true;
    }
    return false;
  }

  function reverse(value) {
    return value.split("").reverse().join("");
  }

  function keyboardHit(text) {
    var seen = {};
    var candidates = [];
    KEYBOARD_SEQUENCES.forEach(function (seq) {
      [seq, reverse(seq)].forEach(function (item) {
        if (!seen[item]) { seen[item] = true; candidates.push(item); }
      });
    });
    candidates.sort(function (a, b) { return b.length - a.length; });
    for (var i = 0; i < candidates.length; i++) {
      if (candidates[i].length >= 4 && text.indexOf(candidates[i]) !== -1) return candidates[i];
    }
    return null;
  }

  function finding(id, title, severity, detail, recommendation) {
    return {
      id: id,
      title: title,
      severity: severity,
      detail: detail,
      recommendation: recommendation
    };
  }

  function ratingFor(score) {
    if (score < 20) return { rating: "Очень слабый", color: "#ef4444" };
    if (score < 40) return { rating: "Слабый", color: "#f97316" };
    if (score < 60) return { rating: "Средний", color: "#eab308" };
    if (score < 80) return { rating: "Надёжный", color: "#22c55e" };
    return { rating: "Отличный", color: "#14b8a6" };
  }

  function humanTime(seconds) {
    if (seconds < 1) return "мгновенно (< 1 сек)";
    var units = [
      [31536000 * 1000000, "млн лет"],
      [31536000 * 1000, "тыс. лет"],
      [31536000, "лет"],
      [86400, "сут"],
      [3600, "ч"],
      [60, "мин"],
      [1, "сек"]
    ];
    for (var i = 0; i < units.length; i++) {
      if (seconds >= units[i][0]) {
        var value = seconds / units[i][0];
        var text = value >= 100 ? value.toFixed(0) : value.toFixed(1).replace(/\.0$/, "");
        return "≈ " + text + " " + units[i][1];
      }
    }
    return "мгновенно";
  }

  function crackTime(entropy) {
    if (entropy >= 90) return "практически невозможно (> 1 млрд лет)";
    var seconds = Math.pow(2, Math.max(0, entropy - 1)) / 10000000000;
    return humanTime(seconds);
  }

  function analyze(password, profile) {
    password = password || "";
    profile = profile || {};
    var findings = [];
    var positives = [];
    var length = password.length;
    var classes = classesOf(password);
    var normalized = normalize(password);
    var alnumValue = alnum(normalized);
    var lower = password.toLowerCase();

    var charsetSize = classes.reduce(function (sum, key) {
      return sum + CHARSET_SIZES[key];
    }, 0) || 1;
    var baseEntropy = length ? length * Math.log2(charsetSize) : 0;
    var uniqueRatio = length ? new Set(password.split("")).size / length : 0;

    // Словарные атаки
    var commonHit = null;
    var wordHit = null;
    for (var i = 0; i < COMMON_PASSWORDS.length; i++) {
      var word = alnum(normalize(COMMON_PASSWORDS[i]));
      if (word.length >= 4 && alnumValue.indexOf(word) !== -1) {
        commonHit = COMMON_PASSWORDS[i];
        break;
      }
    }

    if (commonHit) {
      findings.push(finding(
        "common_password",
        "Пароль основан на часто используемой строке",
        "critical",
        "Обнаружена основа «" + commonHit + "» из списка часто взламываемых паролей.",
        "Полностью замените основу на случайную последовательность."
      ));
    } else {
      for (var w = 0; w < DICTIONARY_WORDS.length; w++) {
        if (DICTIONARY_WORDS[w].length >= 3 && alnumValue.indexOf(DICTIONARY_WORDS[w]) !== -1) {
          wordHit = DICTIONARY_WORDS[w];
          break;
        }
      }
      if (wordHit) {
        findings.push(finding(
          "dictionary_word",
          "Словарное слово в пароле",
          "high",
          "Часть пароля совпадает со словом «" + wordHit + "». Словарные атаки перебирают такие слова первыми.",
          "Добавьте случайные символы или используйте фразу из несвязанных слов."
        ));
      }
    }

    var leetSource = commonHit || wordHit || "";
    if (normalized !== lower && /[A-Za-z]/.test(leetSource)) {
      findings.push(finding(
        "leet_only",
        "Leetspeak-замены",
        "medium",
        "Замены вида 4→a, 0→o, @→a хорошо известны взломщикам и почти не увеличивают энтропию.",
        "Не используйте предсказуемые замены как основную защиту."
      ));
    }

    var walk = keyboardHit(lower);
    if (walk) {
      findings.push(finding(
        "keyboard_walk",
        "Набор на клавиатуре",
        "high",
        "Последовательность «" + walk + "» набирается соседними клавишами.",
        "Избегайте проходов по клавиатуре и последовательностей."
      ));
    }

    if (hasLinearSequence(alnumValue, "0123456789") ||
        hasLinearSequence(alnumValue, "abcdefghijklmnopqrstuvwxyz")) {
      findings.push(finding(
        "sequence",
        "Возрастающая/убывающая последовательность",
        "medium",
        "Обнаружен фрагмент вида 123, 987, abc или cba.",
        "Разорвите последовательность случайными символами."
      ));
    }

    var repeat = password.match(/(.)\1{2,}/);
    if (repeat) {
      findings.push(finding(
        "repeated_chars",
        "Три и более одинаковых символов подряд",
        "medium",
        "Символ «" + repeat[1] + "» повторяется подряд.",
        "Уберите длинные повторы."
      ));
    }

    var pattern = password.match(/(.{2,4})\1+/);
    if (pattern) {
      findings.push(finding(
        "repeated_pattern",
        "Повторяющийся блок",
        "medium",
        "Блок «" + pattern[1] + "» повторяется в пароле.",
        "Используйте неповторяющиеся сегменты."
      ));
    }

    if (/(?:19|20)\d{2}/.test(password) ||
        /(0?[1-9]|[12]\d|3[01])[.\-/](0?[1-9]|1[0-2])[.\-/](\d{2}|\d{4})/.test(password)) {
      findings.push(finding(
        "date_pattern",
        "Дата или год",
        "medium",
        "Пароль содержит год или дату — их легко связать с вашей личностью.",
        "Не используйте даты рождения и важные даты."
      ));
    }

    var profileValues = [
      profile.username || "",
      profile.email ? profile.email.split("@")[0] : "",
      profile.birthYear || ""
    ];
    var personalHit = null;
    for (var p = 0; p < profileValues.length; p++) {
      var value = profileValues[p].trim().toLowerCase();
      if (value.length >= 3 && lower.indexOf(value) !== -1) {
        personalHit = value;
        break;
      }
    }
    if (personalHit) {
      findings.push(finding(
        "personal_info",
        "Личные данные в пароле",
        "high",
        "Часть пароля совпадает с логином, email или годом рождения.",
        "Не включайте в пароль имя, логин и даты."
      ));
    }

    if (length < 8) {
      findings.push(finding(
        "too_short",
        "Слишком короткий пароль",
        "critical",
        "Длина " + length + " символов — этого недостаточно против перебора.",
        "Минимум 12–16 символов."
      ));
    }
    if (classes.length === 1) {
      findings.push(finding(
        "single_class",
        "Один класс символов",
        "high",
        "Используются только строчные, только заглавные или только цифры.",
        "Смешайте строчные, заглавные, цифры и специальные символы."
      ));
    }
    if (classes.indexOf("digit") === -1) {
      findings.push(finding(
        "no_digits",
        "Нет цифр",
        "low",
        "В пароле отсутствуют цифры.",
        "Добавьте несколько случайных цифр."
      ));
    }
    if (classes.indexOf("symbol") === -1) {
      findings.push(finding(
        "no_symbols",
        "Нет специальных символов",
        "low",
        "В пароле нет символов не из алфавита/цифр.",
        "Добавьте символы ! @ # % & * и т.п."
      ));
    }
    if (length >= 6 && uniqueRatio < 0.5) {
      findings.push(finding(
        "low_uniqueness",
        "Низкое разнообразие символов",
        "medium",
        "Много повторяющихся символов снижает эффективную энтропию.",
        "Увеличьте число разных символов."
      ));
    }

    if (length >= 12) positives.push("Длина " + length + " символов (рекомендуется 12+)");
    if (classes.length === 4) positives.push("Использованы все четыре класса символов");
    if (uniqueRatio >= 0.8 && length >= 8) {
      positives.push("Высокая плотность уникальных символов (" + Math.round(uniqueRatio * 100) + "%)");
    }
    if (!findings.length) positives.push("Не найдено словарных слов, дат и клавиатурных шаблонов");

    var penaltyBits = findings.reduce(function (sum, f) {
      return sum + (BIT_PENALTY[f.id] || 0);
    }, 0);
    var effectiveEntropy = Math.max(1, baseEntropy - penaltyBits);

    var lengthScore = Math.min(40, length * 2.5);
    var classScore = { 1: 0, 2: 10, 3: 18, 4: 25 }[classes.length] || 0;
    var uniquenessScore = uniqueRatio * 15;
    var randomnessScore = Math.min(20, effectiveEntropy / 2);

    var raw = lengthScore + classScore + uniquenessScore + randomnessScore;
    raw -= findings.reduce(function (sum, f) {
      return sum + (SEVERITY_WEIGHT[f.severity] || 0);
    }, 0);
    if (length >= 16) raw += 5;
    if (classes.length === 4) raw += 5;
    if (uniqueRatio >= 0.8 && length >= 8) raw += 3;

    var score = Math.max(0, Math.min(100, Math.round(raw)));
    var rated = ratingFor(score);

    var summary;
    if (score >= 80) {
      summary = "Локальная модель считает пароль устойчивым: высокая энтропия, нет очевидных словарных основ и шаблонов ввода.";
    } else if (score >= 60) {
      summary = "Пароль достаточно надёжен, но модель нашла несколько слабых мест. Устраните замечания ниже, чтобы приблизиться к максимальной оценке.";
    } else if (score >= 40) {
      summary = "Пароль средней устойчивости. Есть шаблоны или словарные части, которые существенно облегчают подбор.";
    } else {
      summary = "Пароль уязвим: локальная модель обнаружила критичные шаблоны. Рекомендуется заменить его полностью.";
    }

    return {
      length: length,
      score: score,
      rating: rated.rating,
      rating_color: rated.color,
      entropy_bits: Math.round(baseEntropy * 10) / 10,
      effective_entropy_bits: Math.round(effectiveEntropy * 10) / 10,
      charset_size: charsetSize,
      charset_classes: classes,
      unique_ratio: Math.round(uniqueRatio * 1000) / 1000,
      crack_time: crackTime(effectiveEntropy),
      findings: findings,
      positives: positives,
      ai_summary: summary
    };
  }

  window.PasswordAI = { analyze: analyze };
})();
