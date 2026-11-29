/* UI-логика. Ни одного сетевого запроса с паролем. */
(function () {
  "use strict";

  // --- Демонстрация отсутствия исходящих запросов -----------------------
  var outgoing = 0;
  var counterEl = document.getElementById("networkCounter");

  function refreshCounter() {
    if (!counterEl) return;
    counterEl.textContent = "Исходящие запросы: " + outgoing;
    counterEl.classList.toggle("alert", outgoing > 0);
  }

  var nativeFetch = window.fetch;
  if (nativeFetch) {
    window.fetch = function () {
      outgoing += 1;
      refreshCounter();
      return nativeFetch.apply(this, arguments);
    };
  }

  var nativeOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function () {
    outgoing += 1;
    refreshCounter();
    return nativeOpen.apply(this, arguments);
  };

  var nativeBeacon = navigator.sendBeacon;
  if (nativeBeacon) {
    navigator.sendBeacon = function () {
      outgoing += 1;
      refreshCounter();
      return nativeBeacon.apply(this, arguments);
    };
  }

  refreshCounter();

  // --- Элементы ----------------------------------------------------------
  var passwordInput = document.getElementById("password");
  var usernameInput = document.getElementById("username");
  var emailInput = document.getElementById("email");
  var birthInput = document.getElementById("birthYear");
  var toggleButton = document.getElementById("toggleVisibility");
  var generateButton = document.getElementById("generate");
  var resultSection = document.getElementById("result");

  var gaugeValue = document.getElementById("gaugeValue");
  var scoreValue = document.getElementById("scoreValue");
  var ratingValue = document.getElementById("ratingValue");
  var summaryValue = document.getElementById("summaryValue");
  var entropyValue = document.getElementById("entropyValue");
  var effectiveValue = document.getElementById("effectiveValue");
  var crackValue = document.getElementById("crackValue");
  var findingCount = document.getElementById("findingCount");
  var findingsEl = document.getElementById("findings");
  var positivesEl = document.getElementById("positives");

  var CIRCUMFERENCE = 2 * Math.PI * 52;

  // --- Утилиты -----------------------------------------------------------
  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function renderFindings(findings) {
    findingsEl.replaceChildren();
    findingCount.textContent = String(findings.length);

    if (!findings.length) {
      findingsEl.appendChild(el("p", "empty", "Уязвимостей не обнаружено."));
      return;
    }

    var labels = {
      low: "низкий",
      medium: "средний",
      high: "высокий",
      critical: "критичный"
    };

    findings.forEach(function (item) {
      var card = el("div", "finding " + item.severity);

      var head = el("div", "finding-head");
      head.appendChild(el("span", "finding-title", item.title));
      head.appendChild(el("span", "severity", labels[item.severity] || item.severity));
      card.appendChild(head);

      card.appendChild(el("p", "finding-detail", item.detail));
      card.appendChild(el("p", "finding-fix", "→ " + item.recommendation));
      findingsEl.appendChild(card);
    });
  }

  function renderPositives(positives) {
    positivesEl.replaceChildren();

    if (!positives.length) {
      positivesEl.appendChild(el("p", "empty", "Пока не за что хвалить — улучшите пароль."));
      return;
    }

    positives.forEach(function (text) {
      positivesEl.appendChild(el("div", "positive", text));
    });
  }

  function render(result) {
    resultSection.hidden = false;

    scoreValue.textContent = String(result.score);
    ratingValue.textContent = result.rating;
    ratingValue.style.color = result.rating_color;
    summaryValue.textContent = result.ai_summary;

    entropyValue.textContent = result.entropy_bits + " бит";
    effectiveValue.textContent = result.effective_entropy_bits + " бит";
    crackValue.textContent = result.crack_time;

    gaugeValue.style.stroke = result.rating_color;
    gaugeValue.style.strokeDasharray = String(CIRCUMFERENCE);
    gaugeValue.style.strokeDashoffset = String(CIRCUMFERENCE * (1 - result.score / 100));

    renderFindings(result.findings);
    renderPositives(result.positives);
  }

  function runAnalysis() {
    if (!window.PasswordAI || !passwordInput) return;

    if (!passwordInput.value) {
      resultSection.hidden = true;
      return;
    }

    var result = window.PasswordAI.analyze(passwordInput.value, {
      username: usernameInput ? usernameInput.value : "",
      email: emailInput ? emailInput.value : "",
      birthYear: birthInput ? birthInput.value : ""
    });
    render(result);
  }

  var timer = null;
  function scheduleAnalysis() {
    if (timer) clearTimeout(timer);
    timer = setTimeout(runAnalysis, 140);
  }

  // --- Генерация случайного пароля (только локально) ---------------------
  function generatePassword() {
    var lower = "abcdefghijkmnopqrstuvwxyz";
    var upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    var digits = "23456789";
    var symbols = "!@#$%&*?-_";
    var groups = [lower, upper, digits, symbols];
    var all = groups.join("");
    var length = 20;

    var values = new Uint32Array(length);
    crypto.getRandomValues(values);

    var chars = [];
    for (var i = 0; i < length; i++) {
      chars.push(all[values[i] % all.length]);
    }

    // Гарантируем хотя бы один символ каждого класса.
    groups.forEach(function (group, index) {
      if (!group.split("").some(function (c) { return chars.indexOf(c) !== -1; })) {
        var randomIndex = values[index] % length;
        chars[randomIndex] = group[values[index + 4] % group.length];
      }
    });

    return chars.join("");
  }

  // --- События -----------------------------------------------------------
  if (passwordInput) {
    passwordInput.addEventListener("input", scheduleAnalysis);
  }
  [usernameInput, emailInput, birthInput].forEach(function (input) {
    if (input) input.addEventListener("input", scheduleAnalysis);
  });

  if (toggleButton && passwordInput) {
    toggleButton.addEventListener("click", function () {
      var show = passwordInput.type === "password";
      passwordInput.type = show ? "text" : "password";
      toggleButton.textContent = show ? "Скрыть" : "Показать";
    });
  }

  if (generateButton && passwordInput) {
    generateButton.addEventListener("click", function () {
      passwordInput.value = generatePassword();
      passwordInput.type = "text";
      if (toggleButton) toggleButton.textContent = "Скрыть";
      runAnalysis();
    });
  }
})();
