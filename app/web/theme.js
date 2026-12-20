// Applied before first paint to avoid a theme flash (CSP forbids inline scripts).
(function () {
  try {
    var t = localStorage.getItem("shipshape-theme");
    if (!t) t = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
  } catch (e) { /* ignore */ }
})();
