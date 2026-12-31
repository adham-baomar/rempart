// internal/ui/assets/app.js : tableau de bord. Aucune ressource externe ; tout
// texte reçu est écrit par textContent, jamais interprété comme du HTML.
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var all = function (sel) { return Array.prototype.slice.call(document.querySelectorAll(sel)); };
  var result = null, domain = null, severity = "";

  var SEVERITIES = [
    { id: "critical", label: "Critique", many: "Critiques", icon: "◆" },
    { id: "high", label: "Élevée", many: "Élevées", icon: "▲" },
    { id: "medium", label: "Moyenne", many: "Moyennes", icon: "●" },
    { id: "low", label: "Faible", many: "Faibles", icon: "○" }
  ];

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined) { n.textContent = text; }
    return n;
  }
  function add(parent) {
    for (var i = 1; i < arguments.length; i++) { if (arguments[i]) { parent.appendChild(arguments[i]); } }
    return parent;
  }
  function clear(id) { $(id).textContent = ""; return $(id); }
  function plural(n, one, many) { return n + " " + (n > 1 ? many : one); }
  function num(v) { return v.toLocaleString("fr-FR", { maximumFractionDigits: 1 }); }
  function rank(id) { for (var i = 0; i < SEVERITIES.length; i++) { if (SEVERITIES[i].id === id) { return i; } } return SEVERITIES.length; }
  function sevOf(id) { return SEVERITIES[rank(id)] || { id: id, label: id, icon: "○" }; }
  function badge(id) {
    var s = sevOf(id);
    return add(el("span", "badge " + s.id), el("span", "icon", s.icon), el("span", "", s.label));
  }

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
    var o = el("option", "", label);
    o.value = value;
    select.appendChild(o);
  }

  function loadFiles() {
    return call("/api/files").then(function (list) {
      $("dir").textContent = list.dir;
      if (!$("emergency").value) { $("emergency").value = (list.emergency || []).join(", "); }
      var file = $("file").value, exc = $("exceptions").value;
      clear("file");
      clear("exceptions");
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

  function view(name) {
    $("collectPage").hidden = name !== "collect";
    $("analysisPage").hidden = name === "collect";
    all("nav button").forEach(function (b) { b.classList.toggle("active", b.dataset.view === name); });
    all("[data-panel]").forEach(function (p) { p.hidden = p.dataset.panel !== name; });
    window.scrollTo(0, 0);
  }

  // Anneau du score : la couleur suit le niveau, toujours écrit à côté.
  function gauge(score, level) {
    var NS = "http://www.w3.org/2000/svg", r = 80, round = 2 * Math.PI * r;
    function node(tag, attrs, text) {
      var n = document.createElementNS(NS, tag);
      Object.keys(attrs).forEach(function (k) { n.setAttribute(k, attrs[k]); });
      if (text !== undefined) { n.textContent = text; }
      return n;
    }
    var colors = ["#d03b3b", "#d03b3b", "#ec835a", "#fab219", "#0ca30c", "#0ca30c"];
    var svg = node("svg", { viewBox: "0 0 200 200", "class": "gauge", role: "img", "aria-label": "Score " + Math.round(score) + " sur 100" });
    svg.appendChild(node("circle", { cx: 100, cy: 100, r: r, "class": "track" }));
    if (score > 0) {
      svg.appendChild(node("circle", { cx: 100, cy: 100, r: r, "class": "value", stroke: colors[level] || colors[0], transform: "rotate(-90 100 100)", "stroke-dasharray": (round * score / 100) + " " + round }));
    }
    svg.appendChild(node("text", { x: 100, y: 112, "class": "big" }, Math.round(score)));
    svg.appendChild(node("text", { x: 100, y: 138, "class": "unit" }, "sur 100"));
    return svg;
  }

  function categoryLabel(id) {
    var c = domain.categories.filter(function (x) { return x.id === id; })[0];
    return c ? c.label : id;
  }

  function showFinding(id) {
    severity = "";
    $("catFilter").value = "";
    $("search").value = id;
    renderFindings();
    var d = $("findings").querySelector("details");
    if (d) { d.open = true; }
    view("indicators");
  }

  function renderDashboard() {
    add(clear("gauge"), gauge(domain.score, domain.level));
    $("level").textContent = "Niveau de maturité " + domain.level + " sur 5";
    var note = "Couverture des règles : " + Math.round(domain.coverage * 100) + " %";
    if (domain.indicative) { note += " (score indicatif)"; }
    if (result.score_with_exceptions !== undefined) { note += " · avec exceptions : " + Math.round(result.score_with_exceptions) + "/100"; }
    $("scoreNote").textContent = note;

    var tiles = clear("severities");
    SEVERITIES.forEach(function (s) {
      var t = el("button", "tile " + s.id);
      t.type = "button";
      add(t, el("b", "", (domain.severities || {})[s.id] || 0), add(el("span"), el("span", "icon", s.icon), el("span", "", s.many)));
      t.addEventListener("click", function () {
        severity = s.id;
        $("catFilter").value = "";
        $("search").value = "";
        renderFindings();
        view("indicators");
      });
      tiles.appendChild(t);
    });
    var c = domain.counts || {};
    $("totals").textContent = plural(c.fail || 0, "règle en défaut", "règles en défaut") + " · " + plural(c.pass || 0, "conforme", "conformes") + " · " +
      plural(c.not_evaluated || 0, "non évaluée", "non évaluées") + (c.error ? " · " + plural(c.error, "en erreur", "en erreur") : "");

    var cats = clear("categories");
    domain.categories.forEach(function (k) {
      var card = el("button", "panel category");
      card.type = "button";
      var bar = el("div", "meter"), fill = el("i");
      fill.style.width = (k.evaluated ? k.score : 0) + "%";
      add(bar, fill);
      add(card, el("h3", "", k.label), add(el("div"), el("b", "", k.evaluated ? Math.round(k.score) : "–"), el("span", "muted", k.evaluated ? " / 100" : " non évaluée")),
        bar, el("p", "", k.evaluated ? plural(k.failing, "règle en défaut", "règles en défaut") + " sur " + k.rules + " · niveau " + k.level : "Aucune règle évaluée"));
      card.addEventListener("click", function () {
        severity = "";
        $("search").value = "";
        $("catFilter").value = k.id;
        renderFindings();
        view("indicators");
      });
      cats.appendChild(card);
    });

    var wins = clear("wins");
    var list = (domain.blocking ? [domain.blocking] : []).concat((domain.quick_wins || []).filter(function (w) {
      return !domain.blocking || w.rule_ids.join() !== domain.blocking.rule_ids.join();
    })).slice(0, 5);
    list.forEach(function (w) {
      var f = domain.findings.filter(function (x) { return x.id === w.rule_ids[0]; })[0];
      var b = el("button", "win");
      b.type = "button";
      add(b, el("span", "gain", "+ " + num(w.gain) + " pts"), f ? badge(f.severity) : null,
        el("span", "what", (f ? f.title : w.rule_ids[0]) + (w.rule_ids.length > 1 ? " (et " + (w.rule_ids.length - 1) + " autres)" : "")),
        el("span", "muted", "effort " + w.effort));
      b.addEventListener("click", function () { showFinding(w.rule_ids[0]); });
      wins.appendChild(b);
    });
    if (!list.length) { wins.appendChild(el("p", "muted", "Aucune correction prioritaire.")); }
  }

  function findingNode(f) {
    var d = el("details", "finding " + f.severity), body = el("div", "body");
    add(d, add(el("summary"), badge(f.severity), el("span", "title", f.title), f.accepted ? el("span", "badge low", "Acceptée") : null,
      el("span", "muted", plural(f.total, "objet", "objets")), el("code", "", f.id)));
    // Le détail n'est construit qu'à l'ouverture.
    d.addEventListener("toggle", function () {
      if (!d.open || body.firstChild) { return; }
      add(body, el("h4", "", "Constat"), el("p", "", f.description.trim()));
      if (f.objects && f.objects.length) {
        var ul = el("ul");
        f.objects.forEach(function (o) { ul.appendChild(el("li", "", o.object + (o.tier0 ? " (Tier 0)" : "") + (o.message ? " : " + o.message : ""))); });
        add(body, el("h4", "", "Objets concernés"), ul);
        if (f.total > f.objects.length) { body.appendChild(el("p", "muted", "Les " + f.objects.length + " premiers sur " + f.total + " : liste complète dans le rapport.")); }
      }
      add(body, el("h4", "", "Correction (effort " + f.effort + ")"), el("p", "", (f.fix || "").trim()), f.powershell ? el("pre", "", f.powershell.trim()) : null,
        el("p", "muted", categoryLabel(f.category) + " · niveau ANSSI " + f.anssi_level + " · pénalité " + num(f.penalty)));
    });
    return add(d, body);
  }

  function renderFindings() {
    var chips = clear("sevFilter");
    [{ id: "", many: "Toutes" }].concat(SEVERITIES).forEach(function (s) {
      var b = el("button", s.id === severity ? "active" : "", s.many);
      b.type = "button";
      b.addEventListener("click", function () { severity = s.id; renderFindings(); });
      chips.appendChild(b);
    });
    var cat = $("catFilter").value, q = $("search").value.trim().toLowerCase();
    var list = domain.findings.filter(function (f) {
      if (severity && f.severity !== severity) { return false; }
      if (cat && f.category !== cat) { return false; }
      if (!q) { return true; }
      return [f.id, f.title].concat((f.objects || []).map(function (o) { return o.object; })).join(" ").toLowerCase().indexOf(q) >= 0;
    }).sort(function (a, b) { return rank(a.severity) - rank(b.severity) || b.penalty - a.penalty || a.id.localeCompare(b.id); });
    var box = clear("findings");
    list.forEach(function (f) { box.appendChild(findingNode(f)); });
    $("shown").textContent = plural(list.length, "indicateur en défaut affiché", "indicateurs en défaut affichés") + " sur " + domain.findings.length + ".";
  }

  function renderPaths() {
    var box = clear("paths"), ap = domain.attack_paths;
    $("navPaths").hidden = !ap;
    if (!ap) { $("pathsIntro").textContent = "Aucun chemin vers le Tier 0 détecté avec les données collectées."; return; }
    $("navPaths").textContent = ap.total;
    $("pathsIntro").textContent = plural(ap.total, "principal peut", "principaux peuvent") + " atteindre le Tier 0 (" + plural(ap.certain, "chemin certain", "chemins certains") + ", " +
      plural(ap.conditional, "conditionnel", "conditionnels") + ")." + (ap.truncated ? " " + ap.truncated + " chemins non détaillés." : "");
    (ap.paths || []).forEach(function (p) {
      var card = el("div", "panel path"), chain = el("div", "chain");
      var tag = add(el("span", "badge " + (p.conditional ? "medium" : "critical")), el("span", "icon", p.conditional ? "●" : "◆"),
        el("span", "", p.conditional ? "Conditionnel" : "Certain"));
      add(card, add(el("div"), tag, el("span", "muted", " " + plural(p.hops, "pas", "pas") + (p.open_to_all ? " · ouvert à tous les utilisateurs" : ""))));
      (p.chain || []).forEach(function (h, i) {
        if (i === 0) { chain.appendChild(el("span", "node", h.from)); }
        add(chain, el("span", "edge", "── " + (h.via || h.kind) + " →"), el("span", "node" + (i === p.chain.length - 1 ? " target" : ""), h.to));
      });
      add(card, chain);
      if (p.conditions && p.conditions.length) { card.appendChild(el("p", "muted", "Condition : " + p.conditions.join(" ; "))); }
      box.appendChild(card);
    });
  }

  function selectDomain(i) {
    domain = result.views[i];
    severity = "";
    all("#domainTabs button").forEach(function (b, j) { b.classList.toggle("active", i === j); });
    $("scopeName").textContent = domain.name;
    var meta = [];
    if (domain.collected) { meta.push("Collecte du " + new Date(domain.collected).toLocaleString("fr-FR")); }
    if (domain.dc) { meta.push("sur " + domain.dc); }
    if (result.forest) { meta.push("· score de la forêt " + result.scope + " : " + Math.round(result.score) + "/100"); }
    $("scopeMeta").textContent = meta.join(" ");
    var sel = clear("catFilter");
    option(sel, "", "Toutes les catégories");
    domain.categories.forEach(function (c) { option(sel, c.id, c.label); });
    $("search").value = "";
    $("navFail").textContent = domain.findings.length;
    $("navFail").hidden = false;
    renderDashboard();
    renderFindings();
    renderPaths();
  }

  function show(r) {
    result = r;
    var tabs = clear("domainTabs");
    if (r.views.length > 1) {
      r.views.forEach(function (d, i) {
        var b = el("button", "", d.name + " (" + Math.round(d.score) + ")");
        b.type = "button";
        b.addEventListener("click", function () { selectDomain(i); });
        tabs.appendChild(b);
      });
    }
    var warnings = clear("warnings"), lines = r.warnings.slice();
    if (r.indicative) { lines.unshift("Score indicatif : " + r.indicative); }
    lines.forEach(function (l) { warnings.appendChild(el("li", "", l)); });
    var url = "/report/" + encodeURIComponent(r.id);
    $("report").src = url;
    $("open").href = url;
    selectDomain(0);
    $("empty").hidden = true;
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
      status("");
    }).catch(function (e) {
      $("result").hidden = true;
      $("empty").hidden = false;
      $("navFail").hidden = true;
      $("navPaths").hidden = true;
      status(e.message, true);
    }).then(function () { $("run").disabled = false; });
  });

  $("refresh").addEventListener("click", function () { status(""); loadFiles(); });
  $("catFilter").addEventListener("change", renderFindings);
  $("search").addEventListener("input", renderFindings);
  all("nav button").forEach(function (b) { b.addEventListener("click", function () { view(b.dataset.view); }); });
  all("button[data-format]").forEach(function (b) {
    b.addEventListener("click", function () {
      call("/api/export", { id: result.id, format: b.dataset.format })
        .then(function (r) { status("Enregistré : " + r.file); })
        .catch(function (e) { status(e.message, true); });
    });
  });

  // Écran « Collecte ».
  var timer = 0, newSnapshot = "";
  var MARKS = { "ok": ["good", "✓", "OK"], "attention": ["medium", "●", "Attention"], "échec": ["critical", "◆", "Échec"], "ignoré": ["low", "○", "Ignoré"] };

  function cStatus(text, isError) {
    $("cStatus").textContent = text;
    $("cStatus").className = isError ? "error" : "";
  }

  function collectRequest() {
    return {
      domain: $("cDomain").value.trim(),
      server: $("cServer").value.trim(),
      auth: $("cAuth").value,
      forest: $("cForest").checked,
      probes: all("input[name=probe]:checked").map(function (c) { return c.value; })
    };
  }

  function busy(running) {
    $("collect").disabled = running;
    $("doctor").disabled = running;
    $("cancel").hidden = !running;
    $("navCollect").hidden = !running;
  }

  function showState(s) {
    busy(s.running);
    var started = s.running || s.file || s.error;
    $("progress").hidden = !started;
    if (!started) { return; }
    var ratio = s.total ? s.step / s.total : 0;
    if (!s.running && s.file) { ratio = 1; }
    $("bar").style.width = Math.round(ratio * 100) + "%";
    var text = [];
    if (s.running) {
      if (s.domain) { text.push(s.domain); }
      text.push(s.total ? "[" + s.step + "/" + s.total + "] " + s.label : "Connexion…");
      if (s.entries) { text.push(s.entries + " objets LDAP"); }
    } else {
      text.push(s.file ? (s.error ? "Collecte partielle" : "Collecte terminée") : "Collecte non aboutie");
    }
    text.push(s.seconds + " s");
    $("stepText").textContent = text.join(" · ");
    var w = clear("cWarnings");
    s.warnings.forEach(function (l) { w.appendChild(el("li", "", l)); });
    $("done").hidden = !s.file;
    newSnapshot = s.file;
    $("summary").textContent = s.summary;
    cStatus(s.error, !!s.error);
  }

  function poll() {
    clearTimeout(timer);
    call("/api/collect").then(function (s) {
      showState(s);
      if (s.running) { timer = setTimeout(poll, 500); } else if (s.file) { loadFiles(); }
    }).catch(function (e) { busy(false); cStatus(e.message, true); });
  }

  $("collectForm").addEventListener("submit", function (ev) {
    ev.preventDefault();
    cStatus("");
    $("checks").hidden = true;
    $("done").hidden = true;
    call("/api/collect", collectRequest()).then(function (s) {
      showState(s);
      poll();
    }).catch(function (e) { cStatus(e.message, true); });
  });

  $("cancel").addEventListener("click", function () {
    call("/api/collect/cancel", {}).catch(function (e) { cStatus(e.message, true); });
  });

  $("doctor").addEventListener("click", function () {
    $("checks").hidden = true;
    $("progress").hidden = true;
    $("done").hidden = true;
    $("doctor").disabled = true;
    $("collect").disabled = true;
    cStatus("Diagnostic en cours…");
    call("/api/doctor", collectRequest()).then(function (r) {
      var box = clear("checks");
      (r.checks || []).forEach(function (c) {
        var m = MARKS[c.status] || ["low", "○", c.status], body = el("div");
        add(body, el("p", "", c.name + " : " + c.detail),
          c.unevaluated ? el("p", "muted", plural(c.unevaluated, "règle non évaluée", "règles non évaluées")) : null,
          c.fix ? el("p", "muted", "→ " + c.fix) : null);
        add(box, add(el("div", "check"), add(el("span", "badge " + m[0]), el("span", "icon", m[1]), el("span", "", m[2])), body));
      });
      box.hidden = false;
      cStatus(r.blocked ? "La collecte ne peut pas démarrer : corrigez l'échec, puis relancez le diagnostic." :
        "La collecte peut démarrer : " + r.unevaluated + " règle(s) sur " + r.rules + " ne seront pas évaluées faute d'accès.", r.blocked);
    }).catch(function (e) { cStatus(e.message, true); }).then(function () {
      $("doctor").disabled = false;
      $("collect").disabled = false;
    });
  });

  $("analyzeNew").addEventListener("click", function () {
    loadFiles().then(function () {
      $("file").value = newSnapshot;
      $("domain").value = "";
      view("dashboard");
      $("run").click();
    });
  });

  call("/api/collect/setup").then(function (s) {
    s.auths.forEach(function (a) { option($("cAuth"), a, a === "sspi" ? "Session Windows (SSPI)" : "Ticket Kerberos"); });
    $("cDomain").value = s.domain;
    showState(s.state);
    if (s.state.running) { view("collect"); poll(); }
  }).catch(function (e) { cStatus(e.message, true); });

  loadFiles();
})();
