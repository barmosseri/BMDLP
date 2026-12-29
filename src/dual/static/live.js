// Live dashboard: pages whose <main> has data-live are re-rendered in place as soon as
// new traffic or case changes arrive. Polls a tiny fingerprint and fetches the page only
// when it changes (or every FULL_MS, so rolling time windows keep moving). Updates wait
// while the analyst is typing, selecting text or has unsaved form edits.
(function () {
  "use strict";
  var POLL_MS = 2000, FULL_MS = 30000;
  var main = document.querySelector("main[data-live]");
  if (!main) return;
  var last = null, pending = false, lastFull = Date.now(), busy = false;

  function editing() {
    var a = document.activeElement;
    if (a && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) return true;
    if (window.getSelection && String(window.getSelection()) !== "") return true;
    var fields = main.querySelectorAll("input,textarea,select");
    for (var i = 0; i < fields.length; i++) {
      var f = fields[i];
      if (f.tagName === "SELECT") {
        for (var j = 0; j < f.options.length; j++) {
          if (f.options[j].selected !== f.options[j].defaultSelected) return true;
        }
      } else if (f.type === "checkbox" || f.type === "radio") {
        if (f.checked !== f.defaultChecked) return true;
      } else if (f.type !== "hidden" && f.value !== f.defaultValue) {
        return true;
      }
    }
    return false;
  }

  function get(url) {
    return fetch(url, { credentials: "same-origin", cache: "no-store" }).then(function (r) {
      if (r.redirected || !r.ok) {  // signed out or server error: let the browser handle it
        location.reload();
        throw new Error("reload");
      }
      return r;
    });
  }

  function refresh() {
    busy = true;
    return get(location.href)
      .then(function (r) { return r.text(); })
      .then(function (html) {
        if (editing()) { pending = true; return; }
        var doc = new DOMParser().parseFromString(html, "text/html");
        var fresh = doc.querySelector("main[data-live]");
        if (!fresh) return;
        // keep sections the analyst opened or closed (help, more filters) as they were
        var was = {};
        Array.prototype.forEach.call(main.querySelectorAll("details"), function (d, i) {
          was[d.id || "#" + i] = d.open;
        });
        Array.prototype.forEach.call(fresh.querySelectorAll("details"), function (d, i) {
          var k = d.id || "#" + i;
          if (k in was) d.open = was[k];
        });
        main.innerHTML = fresh.innerHTML;
        document.title = doc.title;
        lastFull = Date.now();
      })
      .catch(function () {})
      .then(function () { busy = false; });
  }

  function tick() {
    if (busy || document.hidden) return;
    get("/api/live")
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (last !== null && d.v !== last) pending = true;
        last = d.v;
        if ((pending || Date.now() - lastFull >= FULL_MS) && !editing()) {
          pending = false;
          return refresh();
        }
      })
      .catch(function () {});
  }

  setInterval(tick, POLL_MS);
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) { lastFull = 0; tick(); }
  });
})();
