/* Small progressive enhancements for the live blocks of the Overview (CSP script-src 'self': no
   string evaluation, no HTML injection, no inline handlers).

   The live area is a block marked data-ops-live that htmx re-fetches every 30 s
   (hx-trigger="every 30s, ops:refresh"). This script only adds three things:

   1. no request is sent while the tab is hidden (a background tab would poll for nothing);
   2. when the tab becomes visible again the block refreshes at once instead of waiting;
   3. a failed refresh is reported inside the block ("data of the previous update is shown")
      instead of piling up a new red alert every 30 s through the generic handler of app.js.
      A successful refresh replaces the block, which hides the notice again.
*/
(function () {
  "use strict";

  var ROOT_SELECTOR = "[data-ops-live]";

  function rootOf(event) {
    var target = event.target;
    if (!(target instanceof Element)) {
      return null;
    }
    return target.closest(ROOT_SELECTOR);
  }

  document.addEventListener("htmx:beforeRequest", function (event) {
    if (document.hidden && rootOf(event)) {
      event.preventDefault();
    }
  });

  document.addEventListener("visibilitychange", function () {
    if (document.hidden || !window.htmx) {
      return;
    }
    var root = document.querySelector(ROOT_SELECTOR);
    if (root) {
      window.htmx.trigger(root, "ops:refresh");
    }
  });

  /* Capture phase on window: runs before the listeners app.js registered on document, and
     stopPropagation keeps the generic "request failed" alert from being added as well. */
  function reportFailure(event) {
    var root = rootOf(event);
    if (!root) {
      return;
    }
    event.stopPropagation();
    var notice = root.querySelector("[data-ops-error]");
    if (notice) {
      notice.hidden = false;
    }
  }

  ["htmx:responseError", "htmx:sendError", "htmx:timeout"].forEach(function (name) {
    window.addEventListener(name, reportFailure, true);
  });
})();
