/* Follow the OS colour scheme (Bootstrap 5.3 reads data-bs-theme). Loaded in <head>, blocking, so
   the page never flashes the wrong theme. No inline script: CSP is script-src 'self'. */
(function () {
  "use strict";
  var root = document.documentElement;
  function apply(dark) {
    root.setAttribute("data-bs-theme", dark ? "dark" : "light");
  }
  try {
    var query = window.matchMedia("(prefers-color-scheme: dark)");
    apply(query.matches);
    if (query.addEventListener) {
      query.addEventListener("change", function (event) {
        apply(event.matches);
      });
    }
  } catch (error) {
    /* no matchMedia: keep Bootstrap's default (light) theme */
  }
})();
