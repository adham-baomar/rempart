// internal/report/assets/report.js : filtres et copie des scripts (aucun appel réseau).
(function () {
  "use strict";
  var findings = Array.prototype.slice.call(document.querySelectorAll("details.finding"));
  var search = document.getElementById("search");
  var buttons = Array.prototype.slice.call(document.querySelectorAll("button[data-filter]"));
  var counter = document.getElementById("shown");
  var state = { status: "fail", severity: "" };

  function apply() {
    var q = (search.value || "").trim().toLowerCase();
    var shown = 0;
    findings.forEach(function (d) {
      var ok = (state.status === "" || d.dataset.status === state.status) &&
               (state.severity === "" || d.dataset.severity === state.severity) &&
               (q === "" || d.textContent.toLowerCase().indexOf(q) !== -1);
      d.classList.toggle("hidden", !ok);
      if (ok) { shown++; }
    });
    counter.textContent = shown;
    buttons.forEach(function (b) {
      b.setAttribute("aria-pressed", String(state[b.dataset.filter] === b.dataset.value));
    });
  }

  buttons.forEach(function (b) {
    b.addEventListener("click", function () {
      state[b.dataset.filter] = b.dataset.value;
      apply();
    });
  });
  search.addEventListener("input", apply);

  // Sans constat en défaut, afficher toutes les règles plutôt qu'une liste vide.
  if (!findings.some(function (d) { return d.dataset.status === "fail"; })) { state.status = ""; }
  document.getElementById("toolbar").classList.remove("hidden");
  apply();

  document.querySelectorAll("button.copy").forEach(function (b) {
    b.addEventListener("click", function () {
      var code = document.getElementById(b.dataset.target).textContent;
      var done = function () { b.textContent = "Copié"; setTimeout(function () { b.textContent = "Copier"; }, 1500); };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(code).then(done);
      } else {
        var t = document.createElement("textarea");
        t.value = code; document.body.appendChild(t); t.select();
        document.execCommand("copy"); document.body.removeChild(t); done();
      }
    });
  });

  // Deux vues : « direction » (indicateurs et synthèse) et « technique ». Un
  // lien vers une règle, ou une adresse #technique, ouvre la vue technique.
  var views = Array.prototype.slice.call(document.querySelectorAll("button[data-view]"));
  function show(view) {
    document.body.className = "view-" + view;
    views.forEach(function (b) {
      b.setAttribute("aria-pressed", String(b.dataset.view === view));
    });
  }
  function isTechnical(hash) {
    if (hash === "#technique") { return true; }
    var target = hash && document.getElementById(hash.slice(1));
    return !!(target && target.closest(".tech-only"));
  }
  if (views.length) {
    views.forEach(function (b) {
      b.addEventListener("click", function () { show(b.dataset.view); });
    });
    document.querySelectorAll('a[href^="#"]').forEach(function (a) {
      a.addEventListener("click", function () {
        if (isTechnical(a.getAttribute("href"))) { show("technique"); }
      });
    });
    window.addEventListener("hashchange", function () {
      if (isTechnical(location.hash)) {
        show("technique");
        (document.getElementById(location.hash.slice(1)) || document.getElementById("views")).scrollIntoView();
      }
    });
    document.getElementById("views").classList.remove("hidden");
    show(isTechnical(location.hash) ? "technique" : "direction");
    if (isTechnical(location.hash) && location.hash !== "#technique") {
      document.getElementById(location.hash.slice(1)).scrollIntoView();
    }
  }

  // À l'impression, tout déplier et tout afficher.
  window.addEventListener("beforeprint", function () {
    findings.forEach(function (d) { d.open = true; d.classList.remove("hidden"); });
  });
})();
