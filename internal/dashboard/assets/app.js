/* Dashboard script — the interaction layer of the redesigned dashboard.

   One IIFE, "use strict", no modules, no bundler, no inline code. The
   script is the only script of the pages (CSP: script-src 'self').

   The modules:

     pollAll           polls the status elements every 3 s over the
                       dashboard's own JSON endpoints.
     setupMenu        the navigation drawer of the narrow viewport.
     setupScrollRegions  makes the really overflowing wrappers focusable.
     setupDropdowns   the kebab menus (<details class="menu">).
     setupDialogs     the confirmation dialogs (<dialog class="dialog">).
     setupTabs        the ARIA tabs.
     setupToasts      lifts the server-rendered flash into a toast layer.

   Contract for pages:
     <p data-poll="/hosts/local/poll/x" data-poll-text="state">…</p>
   Every 3 s the JSON answer is fetched and el.textContent is set from the
   named field. Only textContent is ever written — no markup is ever
   written into the page (XSS). On errors the previous content stays
   unchanged.

   Every module degrades: without JavaScript the page keeps the markup of
   the server. The menus are native <details> elements, the dialogs have a
   <noscript> fallback in the template, the tabs are links and all panels
   stay visible (the stylesheets hide the inactive panels only when the
   script marked the document with the class "js"), and the flash stays
   where the template put it. The script only ever sets attributes,
   moves focus and toggles the "open" property of a <details> — it never
   rewrites the DOM of a menu and never writes markup. */

(function () {
  "use strict";

  /* First action of the script: the stylesheets use html.js to tell the
     scripted page from the no-JS fallback (without JavaScript every tab
     panel stays visible, the drawer keeps the navigation reachable). */
  document.documentElement.classList.add("js");

  var INTERVAL_MS = 3000; /* the polling interval */
  var TOAST_MS = 8000;    /* how long a toast stays on its own */

  /* ------------------------------------------------------------------
     Polling: data-poll / data-poll-text, every 3 s, text only.
     ------------------------------------------------------------------ */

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
        // Text only, never markup: the field replaces textContent.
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

  /* ------------------------------------------------------------------
     The navigation drawer of the narrow viewport.

     The button is hidden in the markup and the navigation is visible, so
     without JavaScript everything stays reachable. On a narrow viewport
     the script shows the button and toggles the class "sidebar-open" on
     the sidebar — the drawer itself is CSS-driven, the navigation is
     never hidden with the hidden attribute. On a wide viewport the button
     stays hidden and the sidebar has no drawer state.
     ------------------------------------------------------------------ */

  function setupMenu() {
    var button = document.querySelector(".menu-toggle");
    if (!button || !window.matchMedia) return;
    var sidebar = document.querySelector("aside.sidebar");
    var close = document.querySelector(".sidebar-close");
    var backdrop = null;

    var narrow = window.matchMedia("(max-width: 63.99rem)");

    // The backdrop covers the page while the drawer is open: a tap beside
    // the drawer closes it (a phone has no Escape key).
    function setBackdrop(on) {
      if (on) {
        if (backdrop) return;
        backdrop = document.createElement("div");
        backdrop.className = "sidebar-backdrop";
        backdrop.addEventListener("click", function () {
          setOpen(false);
          button.focus();
        });
        document.body.appendChild(backdrop);
      } else if (backdrop) {
        if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
        backdrop = null;
      }
    }

    function setOpen(open) {
      button.setAttribute("aria-expanded", open ? "true" : "false");
      if (!sidebar) return;
      if (open) {
        sidebar.classList.add("sidebar-open");
        setBackdrop(true);
      } else {
        sidebar.classList.remove("sidebar-open");
        setBackdrop(false);
      }
    }

    function apply() {
      if (narrow.matches) {
        // The button is hidden in the markup — the script shows it where
        // the drawer is needed.
        button.removeAttribute("hidden");
      } else {
        button.setAttribute("hidden", "");
      }
      // A wide viewport has no drawer state.
      setOpen(false);
    }

    button.addEventListener("click", function () {
      setOpen(button.getAttribute("aria-expanded") !== "true");
    });
    if (close) {
      close.addEventListener("click", function () {
        setOpen(false);
        button.focus();
      });
    }
    document.addEventListener("keydown", function (ev) {
      if (ev.key !== "Escape") return;
      if (button.getAttribute("aria-expanded") !== "true") return;
      setOpen(false);
      button.focus();
    });
    if (narrow.addEventListener) {
      narrow.addEventListener("change", apply);
    } else if (narrow.addListener) {
      narrow.addListener(apply);
    }
    apply();
  }

  /* ------------------------------------------------------------------
     Scroll regions: a wrapper that really overflows becomes a focusable
     region (keyboard access) and loses that again when it fits. Wrappers
     that are regions by markup are left alone.
     ------------------------------------------------------------------ */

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

  /* ------------------------------------------------------------------
     The kebab menus: <details class="menu"> with a
     <summary class="menu-trigger"> and a .menu-items panel.

     Without JavaScript the details element opens natively and the actions
     inside stay real forms. The script adds aria-expanded, closes the
     menu on Escape and on a click outside, moves the focus between the
     .menu-item elements with the arrow keys and activates them with
     Enter or Space. The DOM of the menu is never rewritten: only
     attributes, the focus and the "open" property of the details.
     ------------------------------------------------------------------ */

  // menuTrigger returns the summary of a menu.
  function menuTrigger(details) {
    if (!details) return null;
    var summary = details.querySelector("summary.menu-trigger");
    return summary || details.querySelector("summary");
  }

  // closeMenu closes an open menu. The focus returns to the trigger when
  // the menu still had it (the operator clicked outside onto a control —
  // that focus is left alone) or when the closing was asked for (Escape).
  function closeMenu(details, force) {
    if (!details || details.open !== true) return;
    var trigger = menuTrigger(details);
    var active = document.activeElement;
    var inside = !!(active && details.contains && details.contains(active));
    details.open = false;
    if (!trigger) return;
    trigger.setAttribute("aria-expanded", "false");
    if (force || inside) trigger.focus();
  }

  // menuItems returns the entries of a menu.
  function menuItems(details) {
    return details.querySelectorAll(".menu-item");
  }

  // closestItem returns the .menu-item the event happened in.
  function closestItem(root, target) {
    var node = target;
    while (node && node !== root) {
      if (node.classList && node.classList.contains("menu-item")) return node;
      node = node.parentNode;
    }
    return null;
  }

  // focusItem moves the focus to an entry. A generic element only gets a
  // tabindex — it stays out of the tab order, the arrow keys reach it.
  function focusItem(el) {
    if (!el) return;
    var tag = (el.tagName || "").toLowerCase();
    var native = tag === "a" || tag === "button" || tag === "input" ||
      tag === "select" || tag === "textarea" || tag === "summary";
    if (!native && !el.getAttribute("tabindex")) el.setAttribute("tabindex", "-1");
    if (typeof el.focus === "function") el.focus();
  }

  // moveFocus walks through the entries of a menu (wrapping at the ends).
  function moveFocus(details, from, dir) {
    var list = menuItems(details);
    if (!list.length) return;
    var current = -1;
    for (var i = 0; i < list.length; i++) {
      if (list[i] === from) {
        current = i;
        break;
      }
    }
    var next;
    if (current < 0) {
      next = dir > 0 ? 0 : list.length - 1;
    } else {
      next = (current + dir + list.length) % list.length;
    }
    focusItem(list[next]);
  }

  // activateItem activates an entry: a link navigates, a button submits
  // its form — the form itself is activated through its submit button.
  function activateItem(el) {
    if (!el) return;
    var tag = (el.tagName || "").toLowerCase();
    if (tag === "form") {
      var btn = el.querySelector('button[type="submit"], input[type="submit"], button:not([type])');
      if (btn && typeof btn.click === "function") btn.click();
      return;
    }
    if (typeof el.click === "function") el.click();
  }

  function setupDropdowns() {
    var menus = document.querySelectorAll("details.menu");
    if (!menus.length) return;

    for (var i = 0; i < menus.length; i++) setupDropdown(menus[i]);

    // A click outside the menu closes it.
    document.addEventListener("click", function (ev) {
      var open = document.querySelectorAll("details.menu");
      for (var j = 0; j < open.length; j++) {
        if (open[j].open !== true) continue;
        if (ev.target && open[j].contains(ev.target)) continue;
        closeMenu(open[j], false);
      }
    });

    // Escape closes the menu and returns the focus to the trigger. A modal
    // dialog owns the Escape key: the dialog closes itself, and the menu
    // stays open — otherwise the focus would return to a button that is
    // hidden with the closed menu.
    document.addEventListener("keydown", function (ev) {
      if (ev.key !== "Escape") return;
      if (document.querySelector("dialog[open]")) return;
      var open = document.querySelectorAll("details.menu");
      for (var k = 0; k < open.length; k++) {
        if (open[k].open === true) closeMenu(open[k], true);
      }
    });
  }

  function setupDropdown(details) {
    var summary = menuTrigger(details);
    if (!summary) return;

    function sync() {
      summary.setAttribute("aria-expanded", details.open === true ? "true" : "false");
    }

    sync();
    // The state of a details element changes after the click — the toggle
    // event reports it, the timer is the fallback for older browsers.
    if (details.addEventListener) {
      details.addEventListener("toggle", sync);
    }
    summary.addEventListener("click", function () {
      window.setTimeout(sync, 0);
    });

    // The keyboard of the menu: the arrow keys move between the entries,
    // Enter and Space activate them.
    details.addEventListener("keydown", function (ev) {
      var key = ev.key;
      if (key === "ArrowDown" || key === "ArrowUp") {
        ev.preventDefault();
        moveFocus(details, closestItem(details, ev.target), key === "ArrowDown" ? 1 : -1);
        return;
      }
      if (key === "Enter" || key === " ") {
        var item = closestItem(details, ev.target);
        if (!item) return;
        ev.preventDefault();
        activateItem(item);
        closeMenu(details, true);
      }
    });
  }

  /* ------------------------------------------------------------------
     The confirmation dialogs: a native <dialog class="dialog">.

     A button with data-dialog-open="<id>" opens the dialog with
     showModal(), a button with data-dialog-close closes it again. Escape
     closes a modal dialog natively — the script does not handle it a
     second time. Without JavaScript the <noscript> fallback of the
     template keeps the action reachable.
     ------------------------------------------------------------------ */

  // closestDialog returns the dialog an element belongs to.
  function closestDialog(el) {
    var node = el;
    while (node && node !== document) {
      if ((node.tagName || "").toLowerCase() === "dialog") return node;
      node = node.parentNode;
    }
    return null;
  }

  function setupDialogs() {
    var openers = document.querySelectorAll("[data-dialog-open]");
    for (var i = 0; i < openers.length; i++) bindDialogOpener(openers[i]);
    var closers = document.querySelectorAll("[data-dialog-close]");
    for (var j = 0; j < closers.length; j++) bindDialogCloser(closers[j]);
  }

  function bindDialogOpener(opener) {
    var id = opener.getAttribute("data-dialog-open");
    if (!id) return;
    var dialog = document.getElementById(id);
    if (!dialog) return;
    opener.addEventListener("click", function (ev) {
      ev.preventDefault();
      // A menu that holds the opener closes first.
      var open = document.querySelectorAll("details.menu");
      for (var i = 0; i < open.length; i++) {
        if (open[i].open === true) closeMenu(open[i], false);
      }
      if (typeof dialog.showModal !== "function") return;
      if (dialog.open !== true) {
        dialog.showModal();
        opener.setAttribute("aria-expanded", "true");
      }
    });
    // Closing the dialog — by the button, by Escape or by the browser —
    // returns the focus to the button that opened it. The opener can be
    // hidden (it lives in the menu that closed with the dialog); then the
    // focus goes to the trigger of that menu, which is still visible.
    dialog.addEventListener("close", function () {
      opener.setAttribute("aria-expanded", "false");
      if (typeof opener.focus !== "function") return;
      var visible = opener.getClientRects && opener.getClientRects().length > 0;
      if (!visible && opener.closest) {
        var menu = opener.closest("details.menu");
        var summary = menu ? menu.querySelector("summary.menu-trigger") : null;
        if (summary && typeof summary.focus === "function") {
          summary.focus();
          return;
        }
      }
      opener.focus();
    });
  }

  function bindDialogCloser(closer) {
    closer.addEventListener("click", function (ev) {
      ev.preventDefault();
      var dialog = closestDialog(closer);
      if (!dialog) return;
      if (typeof dialog.close === "function") dialog.close();
    });
  }

  /* ------------------------------------------------------------------
     The tabs: a .tablist with the tabs and the panels.

     The server preselects the tab (aria-selected="true") and the deep
     link ?tab=<id> wins over it. Without JavaScript every panel stays
     visible and the tabs are plain links. The script keeps the selected
     tab, the panels and the roving tabindex in step and writes the tab
     into the URL, so the deep link keeps working.
     ------------------------------------------------------------------ */

  // queryParam reads a parameter of the current URL.
  function queryParam(name) {
    var search = window.location.search || "";
    if (search.charAt(0) === "?") search = search.substring(1);
    if (!search) return null;
    var parts = search.split("&");
    for (var i = 0; i < parts.length; i++) {
      if (!parts[i]) continue;
      var eq = parts[i].indexOf("=");
      var key = eq < 0 ? parts[i] : parts[i].substring(0, eq);
      if (key !== name) continue;
      var value = eq < 0 ? "" : parts[i].substring(eq + 1);
      try {
        return decodeURIComponent(value);
      } catch (e) {
        return value;
      }
    }
    return null;
  }

  // tabParam is the value of the ?tab= parameter of a tab.
  function tabParam(tab) {
    var href = tab.getAttribute("href") || "";
    var m = /[?&]tab=([^&#]*)/.exec(href);
    if (m) {
      try {
        return decodeURIComponent(m[1]);
      } catch (e) {
        return m[1];
      }
    }
    var id = tab.getAttribute("id") || "";
    if (id.indexOf("tab-") === 0) return id.substring(4);
    return id;
  }

  // tabMatches reports whether a tab belongs to the ?tab= parameter.
  function tabMatches(tab, param) {
    var id = tab.getAttribute("id") || "";
    if (id === param) return true;
    if (id === "tab-" + param) return true;
    if (id.replace(/^tab-/, "") === param) return true;
    var value = tabParam(tab);
    if (value && value === param) return true;
    return false;
  }

  // panelOf returns the panel a tab controls.
  function panelOf(tab) {
    var id = tab.getAttribute("aria-controls");
    if (id) {
      var panel = document.getElementById(id);
      if (panel) return panel;
    }
    var tabID = tab.getAttribute("id");
    if (tabID) {
      var panels = document.querySelectorAll(".tabpanel");
      for (var i = 0; i < panels.length; i++) {
        if (panels[i].getAttribute("aria-labelledby") === tabID) return panels[i];
      }
    }
    return null;
  }

  // closestTab returns the tab an event happened in.
  function closestTab(target) {
    var node = target;
    while (node && node !== document) {
      if ((node.getAttribute && node.getAttribute("role")) === "tab") return node;
      node = node.parentNode;
    }
    return null;
  }

  // selectTab marks the tab as selected, moves the roving tabindex and
  // shows its panel.
  function selectTab(tabs, panels, active) {
    var i;
    for (i = 0; i < tabs.length; i++) {
      var on = tabs[i] === active;
      tabs[i].setAttribute("aria-selected", on ? "true" : "false");
      tabs[i].setAttribute("tabindex", on ? "0" : "-1");
    }
    var panel = active ? panelOf(active) : null;
    for (i = 0; i < panels.length; i++) {
      if (panels[i] === panel) {
        panels[i].setAttribute("data-active", "true");
      } else {
        panels[i].removeAttribute("data-active");
      }
    }
  }

  // rememberTab writes the tab into the URL, so the deep link keeps
  // working (the server is never asked again — replaceState).
  function rememberTab(tab) {
    if (!window.history || !window.history.replaceState) return;
    var value = tabParam(tab);
    if (!value) return;
    var loc = window.location;
    var search = loc.search ? loc.search.substring(1) : "";
    var parts = search ? search.split("&") : [];
    var kept = [];
    var replaced = false;
    for (var i = 0; i < parts.length; i++) {
      if (!parts[i]) continue;
      if (parts[i].indexOf("tab=") === 0) {
        if (!replaced) {
          kept.push("tab=" + encodeURIComponent(value));
          replaced = true;
        }
        continue;
      }
      kept.push(parts[i]);
    }
    if (!replaced) kept.push("tab=" + encodeURIComponent(value));
    var next = (loc.pathname || "") + (kept.length ? "?" + kept.join("&") : "") + (loc.hash || "");
    try {
      window.history.replaceState(null, "", next);
    } catch (e) {
      // A history that refuses the change costs nothing.
    }
  }

  function setupTabs() {
    var lists = document.querySelectorAll(".tablist");
    var handled = [];
    for (var i = 0; i < lists.length; i++) {
      var panels = setupTablist(lists[i]);
      for (var j = 0; j < panels.length; j++) {
        if (handled.indexOf(panels[j]) < 0) handled.push(panels[j]);
      }
    }
    // A panel without a tab would stay hidden by the stylesheet — it is
    // shown instead, so no content gets lost.
    var panels = document.querySelectorAll(".tabpanel");
    for (var k = 0; k < panels.length; k++) {
      if (handled.indexOf(panels[k]) < 0) panels[k].setAttribute("data-active", "true");
    }
  }

  function setupTablist(list) {
    var tabs = list.querySelectorAll('[role="tab"]');
    if (!tabs.length) return [];

    var panels = [];
    for (var i = 0; i < tabs.length; i++) {
      var panel = panelOf(tabs[i]);
      if (panel && panels.indexOf(panel) < 0) panels.push(panel);
    }

    // The deep link wins, then the tab the server marked, then the first
    // one — the script never fights the server without a parameter.
    var active = null;
    var param = queryParam("tab");
    if (param) {
      for (i = 0; i < tabs.length; i++) {
        if (tabMatches(tabs[i], param)) {
          active = tabs[i];
          break;
        }
      }
    }
    if (!active) {
      for (i = 0; i < tabs.length; i++) {
        if (tabs[i].getAttribute("aria-selected") === "true") {
          active = tabs[i];
          break;
        }
      }
    }
    if (!active) active = tabs[0];
    selectTab(tabs, panels, active);

    // Clicking a tab does not navigate away — the URL keeps the deep
    // link.
    list.addEventListener("click", function (ev) {
      var tab = closestTab(ev.target);
      if (!tab || !list.contains(tab)) return;
      ev.preventDefault();
      selectTab(tabs, panels, tab);
      rememberTab(tab);
      tab.focus();
    });

    // The arrow keys, Home and End move between the tabs and activate
    // them.
    list.addEventListener("keydown", function (ev) {
      var key = ev.key;
      var index = -1;
      for (var i = 0; i < tabs.length; i++) {
        if (tabs[i] === document.activeElement) {
          index = i;
          break;
        }
      }
      if (index < 0) return;
      var next = -1;
      if (key === "ArrowRight") {
        next = (index + 1) % tabs.length;
      } else if (key === "ArrowLeft") {
        next = (index - 1 + tabs.length) % tabs.length;
      } else if (key === "Home") {
        next = 0;
      } else if (key === "End") {
        next = tabs.length - 1;
      }
      if (next < 0) return;
      ev.preventDefault();
      selectTab(tabs, panels, tabs[next]);
      rememberTab(tabs[next]);
      tabs[next].focus();
    });

    return panels;
  }

  /* ------------------------------------------------------------------
     The toasts: the server renders the flash as
     <p class="flash ok|error|info" role="status|alert">. The script
     moves that element into the toast layer (a move — the element itself
     is kept) and gives it a closing button. Without JavaScript the flash
     simply stays where the template put it. An error stays until the
     operator closes it.
     ------------------------------------------------------------------ */

  function setupToasts() {
    var flashes = document.querySelectorAll(".flash");
    if (!flashes.length) return;
    var container = document.querySelector(".toast-container");
    if (!container) {
      container = document.createElement("div");
      container.className = "toast-container";
      container.setAttribute("role", "status");
      container.setAttribute("aria-live", "polite");
      document.body.appendChild(container);
    }
    for (var i = 0; i < flashes.length; i++) setupToast(flashes[i], container);
  }

  function setupToast(flash, container) {
    if (!flash) return;
    var level = "info";
    if (flash.classList.contains("ok")) {
      level = "ok";
    } else if (flash.classList.contains("error")) {
      level = "error";
    } else if (flash.classList.contains("info")) {
      level = "info";
    }
    // The element keeps its own classes (the flash box) and gets the
    // toast classes: "toast" plus the level.
    var classes = [];
    var current = (flash.className || "").split(/\s+/);
    for (var i = 0; i < current.length; i++) {
      if (current[i] && current[i] !== level) classes.push(current[i]);
    }
    classes.push("toast");
    classes.push(level);
    flash.className = classes.join(" ");
    container.appendChild(flash);

    var button = document.createElement("button");
    button.type = "button";
    button.className = "toast-close";
    button.setAttribute("aria-label", "Meldung schließen");
    button.textContent = "×";
    flash.appendChild(button);
    button.addEventListener("click", function () {
      removeToast(flash);
    });

    // An error (role="alert") never goes away on its own.
    if (level !== "error" && flash.getAttribute("role") !== "alert") {
      window.setTimeout(function () {
        removeToast(flash);
      }, TOAST_MS);
    }
  }

  function removeToast(flash) {
    if (!flash) return;
    if (flash.parentNode) flash.parentNode.removeChild(flash);
  }

  /* ------------------------------------------------------------------
     Start.
     ------------------------------------------------------------------ */

  function start() {
    pollAll();
    setInterval(pollAll, INTERVAL_MS);
    setupMenu();
    setupScrollRegions();
    setupDropdowns();
    setupDialogs();
    setupTabs();
    setupToasts();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
