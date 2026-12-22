/* Dashboard script (phase D, spec 07 §3): polls status elements every 3 s
   over the dashboard's own JSON endpoints. CSP: script-src 'self' — this
   file is the only script; there is no inline code anywhere.

   Contract for pages:
     <p data-poll="/hosts/local/poll/x" data-poll-text="state">…</p>
   Every 3 s the JSON answer is fetched and el.textContent is set from the
   named field. Only textContent is ever written — no page injects markup
   from data (XSS). On errors the previous content stays unchanged. */

(function () {
  "use strict";

  var INTERVAL_MS = 3000;

  function pollOnce(el) {
    var url = el.getAttribute("data-poll");
    var field = el.getAttribute("data-poll-text");
    if (!url) return;
    fetch(url, {
      credentials: "same-origin",
      headers: { "Accept": "application/json" }
    }).then(function (res) {
      if (!res.ok) throw new Error("status " + res.status);
      return res.json();
    }).then(function (data) {
      if (!field || !data) return;
      var value = data[field];
      if (typeof value === "string") {
        // Text only, never HTML: the field replaces textContent.
        el.textContent = value;
      } else if (typeof value === "number" || typeof value === "boolean") {
        el.textContent = String(value);
      }
    }).catch(function () {
      // Unreachable host or a failed request: leave the last value shown.
    });
  }

  function pollAll() {
    var els = document.querySelectorAll("[data-poll]");
    for (var i = 0; i < els.length; i++) pollOnce(els[i]);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () {
      pollAll();
      setInterval(pollAll, INTERVAL_MS);
    });
  } else {
    pollAll();
    setInterval(pollAll, INTERVAL_MS);
  }
})();
