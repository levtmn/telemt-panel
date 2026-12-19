/* Small enhancements of the create form and the user card. Every page works without this script
   (the server pre-fills and validates everything); it only removes paper cuts. No string
   evaluation, no HTML injection, no inline handlers (CSP script-src 'self').

   1. Create form: when the tariff is changed, move the expiry date to "today + the tariff's
      period" (each <option> carries it in data-period-end, computed on the server). A date the
      admin typed or cleared himself is never overwritten.
   2. After a rejected form: scroll to the first invalid field (or to the <details> block marked
      data-failed) and focus it, so the error is not hidden below the fold.
   3. Double submit: a form that was just submitted ignores a second submit (a double click on
      "Создать пользователя" would otherwise report "the login exists" for the user it just
      created, and a second "Сменить секрет" would rotate the secret twice).
   4. Copy buttons of the links section (data-copy). app.js has a generic handler, but it does
      nothing outside a secure context (plain http, e.g. a tunnel to the dev VM), says nothing when
      the browser refuses, and a second click within 1.5 s leaves the label stuck on
      "Скопировано". This handler runs first (capture phase), falls back to a hidden textarea and
      execCommand("copy"), always reports the outcome and restores the original label. */
(function () {
  "use strict";

  function periodEnd(select) {
    var option = select.options[select.selectedIndex];
    return option ? option.getAttribute("data-period-end") || "" : "";
  }

  function followPlanPeriod() {
    var plan = document.getElementById("f-plan_id");
    var expiry = document.getElementById("f-expires_on");
    if (!plan || !expiry || !plan.options || !plan.hasAttribute("data-follows-expiry")) {
      return;
    }
    var touched = expiry.value !== periodEnd(plan);
    expiry.addEventListener("input", function () {
      touched = true;
    });
    plan.addEventListener("change", function () {
      if (!touched) {
        expiry.value = periodEnd(plan);
      }
    });
  }

  function showFirstError() {
    var failed = document.querySelector("details[data-failed]");
    var invalid = document.querySelector("[aria-invalid='true']");
    var target = invalid || failed;
    if (!target || !target.scrollIntoView) {
      return;
    }
    target.scrollIntoView({ block: "center" });
    if (invalid && invalid.focus) {
      invalid.focus({ preventScroll: true });
    }
  }

  var RELEASE_MS = 15000;

  function release(form) {
    form.removeAttribute("data-submitting");
    var buttons = form.querySelectorAll("button[type='submit'], input[type='submit']");
    for (var i = 0; i < buttons.length; i += 1) {
      buttons[i].disabled = false;
    }
  }

  function guardDoubleSubmit() {
    document.addEventListener("submit", function (event) {
      var form = event.target;
      if (!form || !form.getAttribute || event.defaultPrevented) {
        return; /* a cancelled confirm() (app.js) must not lock the form */
      }
      if ((form.getAttribute("method") || "get").toLowerCase() !== "post") {
        return;
      }
      if (!form.closest("main")) {
        return;
      }
      if (form.getAttribute("data-submitting") === "1") {
        event.preventDefault();
        return;
      }
      form.setAttribute("data-submitting", "1");
      /* Disable the buttons after the browser has collected the form data. */
      window.setTimeout(function () {
        var buttons = form.querySelectorAll("button[type='submit'], input[type='submit']");
        for (var i = 0; i < buttons.length; i += 1) {
          buttons[i].disabled = true;
        }
      }, 0);
      /* If the request never finishes (network trouble) the admin can try again. */
      window.setTimeout(function () {
        release(form);
      }, RELEASE_MS);
    });
    /* Back/forward cache: a restored page must not keep its buttons disabled. */
    window.addEventListener("pageshow", function (event) {
      if (event.persisted) {
        var forms = document.querySelectorAll("form[data-submitting]");
        for (var i = 0; i < forms.length; i += 1) {
          release(forms[i]);
        }
      }
    });
  }

  var COPY_LABEL_MS = 1500;

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var buffer = document.createElement("textarea");
      buffer.value = text;
      buffer.setAttribute("readonly", "");
      buffer.className = "users-copy-buffer";
      document.body.appendChild(buffer);
      buffer.select();
      var done = false;
      try {
        done = document.execCommand("copy");
      } catch (error) {
        done = false;
      }
      document.body.removeChild(buffer);
      if (done) {
        resolve();
      } else {
        reject(new Error("copy refused"));
      }
    });
  }

  function showCopyResult(button, text) {
    if (!button.hasAttribute("data-label")) {
      button.setAttribute("data-label", button.textContent);
    }
    button.textContent = text;
    window.clearTimeout(button.usersCopyTimer);
    button.usersCopyTimer = window.setTimeout(function () {
      button.textContent = button.getAttribute("data-label");
    }, COPY_LABEL_MS);
  }

  function handleCopyButtons() {
    document.addEventListener(
      "click",
      function (event) {
        var origin = event.target;
        if (!(origin instanceof Element)) {
          return;
        }
        var button = origin.closest(".users-link [data-copy]");
        if (!button) {
          return;
        }
        event.stopPropagation(); /* app.js must not run its own copy as well */
        copyText(button.getAttribute("data-copy") || "").then(
          function () {
            showCopyResult(button, "Скопировано");
          },
          function () {
            showCopyResult(button, "Не удалось скопировать");
          }
        );
      },
      true
    );
  }

  followPlanPeriod();
  showFirstError();
  guardDoubleSubmit();
  handleCopyButtons();
})();
