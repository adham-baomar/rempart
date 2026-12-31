// internal/ui/assets/app.js : écran Résultats. Aucune ressource externe ;
// tout texte reçu est écrit par textContent, jamais interprété comme du HTML.
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var current = "";

  function status(text, isError) {
    $("status").textContent = text;
    $("status").className = isError ? "error" : "";
  }

  function call(path, body) {
    var opts = { credentials: "same-origin" };
    if (body) {
      opts.method = "POST";
      opts.headers = { "Content-Type": "application/json" };
      opts.body = JSON.stringify(body);
    }
    return fetch(path, opts).then(function (res) {
      return res.text().then(function (text) {
        var data;
        try { data = JSON.parse(text); } catch (e) { data = { error: text.trim() }; }
        if (!res.ok) { throw new Error(data.error || ("erreur " + res.status)); }
        return data;
      });
    }, function () {
      throw new Error("serveur arrêté : relancez « rempart ui »");
    });
  }

  function option(select, value, label) {
    var o = document.createElement("option");
    o.value = value;
    o.textContent = label;
    select.appendChild(o);
  }

  function loadFiles() {
    return call("/api/files").then(function (list) {
      $("dir").textContent = list.dir;
      if (!$("emergency").value) { $("emergency").value = (list.emergency || []).join(", "); }
      var file = $("file").value, exc = $("exceptions").value;
      $("file").textContent = "";
      $("exceptions").textContent = "";
      list.snapshots.forEach(function (f) {
        option($("file"), f.name, f.name + " (" + new Date(f.modified).toLocaleString("fr-FR") + ")");
      });
      option($("exceptions"), "", "aucune");
      list.exceptions.forEach(function (f) { option($("exceptions"), f.name, f.name); });
      if (list.snapshots.some(function (f) { return f.name === file; })) { $("file").value = file; }
      if (list.exceptions.some(function (f) { return f.name === exc; })) { $("exceptions").value = exc; }
      if (!list.snapshots.length) { status("Aucun snapshot JSON dans ce dossier : lancez « rempart collect », puis actualisez.", true); }
    }).catch(function (e) { status(e.message, true); });
  }

  function card(value, label) {
    var d = document.createElement("div"), b = document.createElement("b"), s = document.createElement("span");
    d.className = "card";
    b.textContent = value;
    s.textContent = label;
    d.appendChild(b);
    d.appendChild(s);
    $("cards").appendChild(d);
  }

  function items(list, lines) {
    list.textContent = "";
    lines.forEach(function (line) {
      var li = document.createElement("li");
      li.textContent = line;
      list.appendChild(li);
    });
  }

  function show(r) {
    current = r.id;
    $("cards").textContent = "";
    card(Math.round(r.score) + "/100", (r.forest ? "Score de la forêt " : "Score de ") + r.scope);
    card(r.level + "/5", "Niveau de maturité");
    card(r.counts.fail || 0, "Règles en défaut");
    card(r.counts.pass || 0, "Conformes");
    card(r.counts.not_evaluated || 0, "Non évaluées");
    if (r.counts.error) { card(r.counts.error, "En erreur"); }
    if (r.score_with_exceptions !== undefined) { card(Math.round(r.score_with_exceptions) + "/100", "Avec exceptions"); }
    items($("domains"), r.domains.map(function (d) {
      return d.name + " : " + Math.round(d.score) + "/100, niveau " + d.level + ", " + d.failing + " règle(s) en défaut" + (d.indicative ? " (indicatif)" : "");
    }));
    var warnings = r.warnings.slice();
    if (r.indicative) { warnings.unshift("Score indicatif : " + r.indicative); }
    items($("warnings"), warnings);
    var url = "/report/" + encodeURIComponent(r.id);
    $("report").src = url;
    $("open").href = url;
    $("result").hidden = false;
  }

  $("form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    $("run").disabled = true;
    status("Analyse en cours…");
    call("/api/analyze", {
      file: $("file").value,
      domain: $("domain").value.trim(),
      exceptions: $("exceptions").value,
      emergency: $("emergency").value
    }).then(function (r) {
      show(r);
      status("Analyse terminée.");
    }).catch(function (e) {
      $("result").hidden = true;
      status(e.message, true);
    }).then(function () { $("run").disabled = false; });
  });

  $("refresh").addEventListener("click", function () { status(""); loadFiles(); });

  Array.prototype.forEach.call(document.querySelectorAll("button[data-format]"), function (b) {
    b.addEventListener("click", function () {
      call("/api/export", { id: current, format: b.dataset.format })
        .then(function (r) { status("Enregistré : " + r.file); })
        .catch(function (e) { status(e.message, true); });
    });
  });

  loadFiles();
})();
