/* Dashboard script (phase D, spec 07 §3): polls status elements every 3 s
   over the dashboard's own JSON endpoints. CSP: script-src 'self' — this
   file is the only script; there is no inline code anywhere.

   Contract for pages:
     <p data-poll="/hosts/local/poll/x" data-poll-text="state">…</p>
   Every 3 s the JSON answer is fetched and el.textContent is set from the
   named field. Only textContent is ever written — no page injects markup
   from data (XSS). On errors the previous content stays unchanged.

   Menu: on narrow viewports the navigation collapses behind a button
   (setupMenu). The button is hidden in the markup and the navigation is
   open, so without JavaScript everything stays reachable; the script only
   toggles attributes, it never writes markup. The same holds for the
   scroll regions (setupScrollRegions). */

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

  // The menu of narrow viewports: shows the button and collapses the
  // navigation while the viewport is narrow; on wide viewports the button
  // is hidden and the navigation open. Escape closes the menu.
  function setupMenu() {
    var button = document.querySelector(".menu-toggle");
    var nav = document.getElementById("main-nav");
    if (!button || !nav || !window.matchMedia) return;

    var narrow = window.matchMedia("(max-width: 63.99rem)");

    function setOpen(open) {
      button.setAttribute("aria-expanded", open ? "true" : "false");
      if (open) {
        nav.removeAttribute("hidden");
      } else {
        nav.setAttribute("hidden", "");
      }
    }

    function apply() {
      if (narrow.matches) {
        button.removeAttribute("hidden");
        setOpen(false);
      } else {
        button.setAttribute("hidden", "");
        button.setAttribute("aria-expanded", "false");
        nav.removeAttribute("hidden");
      }
    }

    button.addEventListener("click", function () {
      setOpen(button.getAttribute("aria-expanded") !== "true");
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && button.getAttribute("aria-expanded") === "true") {
        setOpen(false);
        button.focus();
      }
    });
    if (narrow.addEventListener) {
      narrow.addEventListener("change", apply);
    } else if (narrow.addListener) {
      narrow.addListener(apply);
    }
    apply();
  }

  // Scroll regions: a wrapper that really overflows becomes a focusable
  // region (keyboard access) and loses that again when it fits. Wrappers
  // that are regions by markup are left alone.
  function setupScrollRegions() {
    var wraps = document.querySelectorAll(".table-scroll, .log-scroll");
    if (!wraps.length || !window.addEventListener) return;

    function refresh() {
      for (var i = 0; i < wraps.length; i++) {
        var w = wraps[i];
        var own = w.getAttribute("data-scroll-region") === "1";
        if (!own && w.hasAttribute("role")) continue; // a region by markup
        if (w.scrollWidth > w.clientWidth + 1) {
          var cap = w.querySelector("caption");
          w.setAttribute("tabindex", "0");
          w.setAttribute("role", "region");
          w.setAttribute("aria-label", cap ? cap.textContent.replace(/\s+/g, " ").trim() : "Log-Ausgabe");
          w.setAttribute("data-scroll-region", "1");
        } else if (w.getAttribute("data-scroll-region") === "1") {
          w.removeAttribute("tabindex");
          w.removeAttribute("role");
          w.removeAttribute("aria-label");
          w.removeAttribute("data-scroll-region");
        }
      }
    }

    window.addEventListener("resize", refresh);
    refresh();
  }

  function start() {
    pollAll();
    setInterval(pollAll, INTERVAL_MS);
    setupMenu();
    setupScrollRegions();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
