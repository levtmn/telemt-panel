/* Small progressive enhancements: no string evaluation, no HTML injection, no inline handlers
   (CSP script-src 'self').

   Attributes other templates can use:
     data-confirm="Вопрос?"          on a <form> or its submit button: ask before submitting
     data-copy="text"                on a button: copy the literal text to the clipboard
     data-copy-from="#selector"      on a button: copy the value/text of that element
*/
(function () {
  "use strict";

  function showAlert(text, level) {
    var area = document.getElementById("flash-area");
    if (!area) {
      return;
    }
    var box = document.createElement("div");
    box.className = "alert alert-" + level + " alert-dismissible";
    box.setAttribute("role", "alert");
    box.textContent = text;
    var close = document.createElement("button");
    close.type = "button";
    close.className = "btn-close";
    close.setAttribute("data-bs-dismiss", "alert");
    close.setAttribute("aria-label", "Закрыть");
    box.appendChild(close);
    area.appendChild(box);
  }

  /* Copy to the clipboard; falls back to a hidden textarea when the async API is unavailable
     (plain http, old browsers). Resolves on success, rejects on failure. */
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.top = "-1000px";
      document.body.appendChild(area);
      area.select();
      var ok = false;
      try {
        ok = document.execCommand("copy");
      } catch (err) {
        ok = false;
      }
      document.body.removeChild(area);
      if (ok) {
        resolve();
      } else {
        reject(new Error("copy failed"));
      }
    });
  }

  /* Show a temporary label on the button; quick repeated clicks never leave it stuck. */
  function flashLabel(button, label) {
    if (!button.hasAttribute("data-label")) {
      button.setAttribute("data-label", button.textContent);
    }
    window.clearTimeout(button._labelTimer);
    button.textContent = label;
    button._labelTimer = window.setTimeout(function () {
      button.textContent = button.getAttribute("data-label");
      button.removeAttribute("data-label");
    }, 1500);
  }

  /* htmx does not swap 4xx/5xx responses; tell the admin instead of failing silently. */
  document.addEventListener("htmx:responseError", function (event) {
    var xhr = event.detail && event.detail.xhr;
    var status = xhr ? xhr.status : 0;
    showAlert("Не удалось выполнить запрос (код " + status + "). Обновите страницу и повторите.", "danger");
  });
  document.addEventListener("htmx:sendError", function () {
    showAlert("Нет связи с панелью. Проверьте подключение и повторите.", "danger");
  });
  document.addEventListener("htmx:timeout", function () {
    showAlert("Панель не ответила вовремя. Повторите запрос.", "warning");
  });

  /* Capture phase: runs before htmx's own submit handler, so a cancelled confirm stops both. */
  document.addEventListener(
    "submit",
    function (event) {
      var form = event.target;
      var submitter = event.submitter;
      var question = null;
      if (submitter && submitter.getAttribute) {
        question = submitter.getAttribute("data-confirm");
      }
      if (!question && form && form.getAttribute) {
        question = form.getAttribute("data-confirm");
      }
      if (question && !window.confirm(question)) {
        event.preventDefault();
        event.stopPropagation();
      }
    },
    true
  );

  document.addEventListener("click", function (event) {
    var origin = event.target;
    if (!(origin instanceof Element)) {
      return;
    }
    var button = origin.closest("[data-copy], [data-copy-from]");
    if (!button) {
      return;
    }
    var text = button.getAttribute("data-copy");
    if (text === null) {
      var source = document.querySelector(button.getAttribute("data-copy-from"));
      text = source ? ("value" in source ? source.value : source.textContent) : "";
    }
    event.preventDefault();
    copyText(text).then(function () {
      flashLabel(button, "Скопировано");
    }, function () {
      flashLabel(button, "Не удалось скопировать");
    });
  });
})();
