// internal/ui/assets/editor.js : écrans « Exceptions » et « Règles ». Comme
// app.js, tout texte reçu est écrit par textContent ou value.
(function () {
  "use strict";
  var R = window.rempart, $ = R.$, el = R.el, add = R.add, clear = R.clear, call = R.call, option = R.option;
  var entries = [], editing = -1, opened = { name: "", sha256: "" }, dirty = false;
  var catalogue = [], chosen = "";

  var TEMPLATE = [
    "id: RMP-PRIV-900", "schema_version: 1", "revision: 1", "status: experimental",
    "title: Comptes privilégiés actifs au mot de passe âgé de plus d'un an",
    "description: >", "  Règle locale : adapter la condition à votre politique.",
    "category: privileged_accounts", "severity: medium", "anssi_level: 3", "weight: 3",
    "references: {}", "target:", "  collection: accounts", "  requires: [ldap]",
    "condition:", "  engine: expr", "  where: |", "    obj.enabled && obj.privileged && obj.passwordAgeDays > 365",
    "evidence:", "  fields: [sAMAccountName, passwordAgeDays]",
    "  message: \"{{ .sAMAccountName }} : mot de passe âgé de {{ .passwordAgeDays }} jours.\"",
    "remediation:", "  summary: Changer le mot de passe du compte.", "  effort: 1",
    "  powershell: |", "    # Changement manuel par le titulaire du compte.", ""
  ].join("\n");

  var STATUS = { pass: ["good", "Conforme"], fail: ["critical", "En défaut"], not_evaluated: ["low", "Non évaluée"], error: ["high", "Erreur"] };
  var XSTATUS = { active: ["good", "Active"], expired: ["critical", "Échue"], stale: ["medium", "Sans objet"], not_checked: ["low", "Non vérifiée"], out_of_scope: ["low", "Autre domaine"] };

  function say(id, text, isError) {
    $(id).textContent = text;
    $(id).className = isError ? "error" : "";
  }

  function tag(map, key) {
    var t = map[key] || ["low", key];
    return el("span", "badge " + t[0], t[1]);
  }

  function button(label, onClick) {
    var b = el("button", "", label);
    b.type = "button";
    b.addEventListener("click", onClick);
    return b;
  }

  function trial(p) {
    return { file: $(p + "File").value, domain: $(p + "Domain").value.trim(), emergency: $(p + "Emergency").value };
  }

  // Un seul calcul à la fois par écran : les boutons attendent la réponse.
  function run(statusId, buttons, text, promise) {
    say(statusId, text);
    buttons.forEach(function (b) { $(b).disabled = true; });
    return promise.catch(function (e) { say(statusId, e.message, true); })
      .then(function () { buttons.forEach(function (b) { $(b).disabled = false; }); });
  }

  R.hooks.files.push(function (list) {
    ["xFile", "rFile"].forEach(function (id) {
      var old = $(id).value;
      clear(id);
      list.snapshots.forEach(function (f) { option($(id), f.name, f.name); });
      if (list.snapshots.some(function (f) { return f.name === old; })) { $(id).value = old; }
    });
    ["xEmergency", "rEmergency"].forEach(function (id) {
      if (!$(id).value) { $(id).value = (list.emergency || []).join(", "); }
    });
    clear("xOpen");
    option($("xOpen"), "", "nouveau fichier");
    list.exceptions.forEach(function (f) { option($("xOpen"), f.name, f.name); });
    $("xOpen").value = list.exceptions.some(function (f) { return f.name === opened.name; }) ? opened.name : "";
  });

  R.hooks.view.push(function (name) {
    if (name !== "rules" && name !== "exceptions") { return; }
    var cur = R.current();
    ["x", "r"].forEach(function (p) {
      if (cur.analyzed.file) {
        $(p + "File").value = cur.analyzed.file;
        $(p + "Domain").value = cur.analyzed.domain;
        $(p + "Emergency").value = cur.analyzed.emergency;
      }
    });
    loadRules();
  });

  // ---- Règles ----

  function renderCatalogue() {
    var box = clear("rList"), q = $("rSearch").value.trim().toLowerCase();
    catalogue.forEach(function (r) {
      if (q && (r.id + " " + r.title + " " + r.category).toLowerCase().indexOf(q) < 0) { return; }
      var b = button("", function () { openRule(r.id); });
      var note = r.external ? (r.replaces ? " · remplace la règle intégrée" : " · règle locale") : "";
      add(b, el("small", "", r.id + note), el("span", "", r.title));
      if (r.id === chosen) { b.className = "active"; }
      box.appendChild(b);
    });
  }

  function loadRules() {
    call("/api/rules").then(function (list) {
      catalogue = list.rules;
      $("rDir").textContent = "Règles locales : " + list.dir + (list.applied ? " (utilisées par les analyses)." : " (non utilisées : relancer « rempart ui » avec --rules-dir).");
      var ids = clear("ruleIds");
      catalogue.forEach(function (r) { option(ids, r.id, r.title); });
      renderCatalogue();
    }).catch(function (e) { say("rStatus", e.message, true); say("xStatus", e.message, true); });
  }

  function edited() {
    $("rConfirm").hidden = true;
    $("rResult").hidden = true;
  }

  function openRule(id) {
    call("/api/rules/source?id=" + encodeURIComponent(id)).then(function (r) {
      chosen = id;
      $("rYaml").value = r.yaml;
      edited();
      say("rStatus", r.external ? "" : "Règle intégrée : pour créer une variante, changez son identifiant.");
      renderCatalogue();
    }).catch(function (e) { say("rStatus", e.message, true); });
  }

  $("rSearch").addEventListener("input", renderCatalogue);
  $("rYaml").addEventListener("input", edited);
  $("rNew").addEventListener("click", function () {
    chosen = "";
    $("rYaml").value = TEMPLATE;
    edited();
    say("rStatus", "");
    renderCatalogue();
  });

  $("rTest").addEventListener("click", function () {
    var req = trial("r");
    req.yaml = $("rYaml").value;
    $("rResult").hidden = true;
    run("rStatus", ["rTest", "rSave"], "Essai en cours…", call("/api/rules/test", req).then(function (r) {
      var box = clear("rResult");
      var head = add(el("div", "check"), tag(STATUS, r.status),
        el("p", "grow", r.id + " sur " + r.domain + " : " + R.plural(r.matches.length, "objet en défaut", "objets en défaut") +
          " sur " + R.plural(r.checked, "examiné", "examinés") + (r.unread ? ", " + R.plural(r.unread, "non lu", "non lus") : "") +
          (r.reason ? ". " + r.reason : ".")));
      box.appendChild(head);
      r.matches.forEach(function (m) {
        box.appendChild(add(el("div", "check"), add(el("p", "grow"), el("b", "", m.object), el("br"), el("span", "muted", m.message))));
      });
      box.hidden = false;
      say("rStatus", "");
    }));
  });

  function saveRule(confirm) {
    run("rStatus", ["rTest", "rSave", "rConfirm"], "Enregistrement…", call("/api/rules/save", { yaml: $("rYaml").value, confirm: confirm }).then(function (r) {
      if (r.confirm) {
        $("rConfirm").hidden = false;
        say("rStatus", r.confirm, true);
        return;
      }
      $("rConfirm").hidden = true;
      say("rStatus", "Enregistrée : " + r.path + (r.applied ? ". Relancez l'analyse pour l'appliquer." : ". Pour l'appliquer, relancez « rempart ui » avec --rules-dir regles."));
      loadRules();
    }));
  }
  $("rSave").addEventListener("click", function () { saveRule(false); });
  $("rConfirm").addEventListener("click", function () { saveRule(true); });

  // ---- Exceptions ----

  function today() {
    var d = new Date();
    return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10);
  }

  function resetForm() {
    editing = -1;
    $("xForm").reset();
    $("xOn").value = today();
    $("xTitle").textContent = "Nouvelle exception";
  }

  function renderEntries() {
    var box = clear("xList");
    if (!entries.length) { box.appendChild(el("p", "muted", "Aucune exception : remplissez le formulaire ci-dessous.")); }
    entries.forEach(function (x, i) {
      add(box, add(el("div", "check"),
        add(el("p", "grow"), el("b", "", x.id + " · " + x.rule), el("br"),
          el("span", "muted", x.objects.join(", ") + " · jusqu'au " + x.expires + ", approuvée par " + x.approved_by)),
        button("Modifier", function () {
          editing = i;
          $("xId").value = x.id;
          $("xRule").value = x.rule;
          $("xDomain").value = x.domain || "";
          $("xObjects").value = x.objects.join("\n");
          $("xWhy").value = x.justification;
          $("xBy").value = x.approved_by;
          $("xOn").value = x.approved_on;
          $("xEnd").value = x.expires;
          $("xTitle").textContent = "Modifier " + x.id;
          $("xForm").scrollIntoView();
        }),
        button("Retirer", function () {
          entries.splice(i, 1);
          dirty = true;
          resetForm();
          renderEntries();
        })));
    });
  }

  function forget() {
    entries = [];
    opened = { name: "", sha256: "" };
    dirty = false;
    $("xSigned").hidden = true;
    $("xResult").hidden = true;
  }

  function signed(on) {
    $("xSigned").hidden = !on;
    $("xSigned").textContent = on ? "Ce fichier a une signature (.sig) : toute modification l'invalide, il faudra le signer à nouveau avec « rempart sign »." : "";
  }

  var discard = "";
  $("xOpen").addEventListener("change", function () {
    var name = $("xOpen").value;
    // Des modifications non enregistrées : un second choix confirme l'abandon.
    if (dirty && discard !== name) {
      discard = name;
      $("xOpen").value = opened.name;
      say("xStatus", "Modifications non enregistrées : choisissez à nouveau pour les abandonner.", true);
      return;
    }
    discard = "";
    forget();
    resetForm();
    say("xStatus", "");
    $("xName").value = name;
    renderEntries();
    if (!name) { return; }
    call("/api/exceptions?file=" + encodeURIComponent(name)).then(function (f) {
      entries = f.exceptions;
      opened = { name: name, sha256: f.sha256 };
      $("xOpen").value = name;
      signed(f.signed);
      renderEntries();
    }).catch(function (e) { say("xStatus", e.message, true); });
  });

  $("xForm").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var x = {
      id: $("xId").value.trim(), rule: $("xRule").value.trim(), domain: $("xDomain").value.trim(),
      objects: $("xObjects").value.split("\n").map(function (s) { return s.trim(); }).filter(Boolean),
      justification: $("xWhy").value.trim(), approved_by: $("xBy").value.trim(),
      approved_on: $("xOn").value, expires: $("xEnd").value
    };
    if (!x.id || !x.rule || !x.objects.length || !x.justification || !x.approved_by || !x.approved_on || !x.expires) {
      say("xStatus", "Tous les champs sont obligatoires, sauf le domaine.", true);
      return;
    }
    if (editing >= 0) { entries[editing] = x; } else { entries.push(x); }
    dirty = true;
    $("xResult").hidden = true;
    resetForm();
    renderEntries();
    say("xStatus", "Liste mise à jour, pas encore enregistrée.");
  });
  $("xReset").addEventListener("click", resetForm);

  $("xFill").addEventListener("click", function () {
    var cur = R.current(), rule = $("xRule").value.trim();
    var found = cur.domain && cur.domain.findings.filter(function (f) { return f.id === rule; })[0];
    if (!found) {
      say("xStatus", cur.domain ? "La dernière analyse n'a aucun défaut pour « " + rule + " »." : "Analysez d'abord un snapshot (« Tableau de bord »).", true);
      return;
    }
    $("xObjects").value = found.objects.map(function (m) { return m.object; }).join("\n");
    say("xStatus", "Gardez seulement les objets que vous acceptez.");
  });

  $("xTest").addEventListener("click", function () {
    var req = trial("x");
    req.exceptions = entries;
    $("xResult").hidden = true;
    run("xStatus", ["xTest", "xSave"], "Essai en cours…", call("/api/exceptions/test", req).then(function (r) {
      var box = clear("xResult");
      add(box, el("p", "strong", "Score sur " + r.domain + " : " + R.num(r.score) + " → " + R.num(r.score_with_exceptions) + " avec les exceptions."));
      r.items.forEach(function (i) {
        var detail = R.plural(i.matched.length, "objet accepté", "objets acceptés");
        if (i.unmatched && i.unmatched.length) { detail += " ; plus en défaut : " + i.unmatched.join(", "); }
        add(box, add(el("div", "check"), tag(XSTATUS, i.status), el("p", "grow", i.id + " · " + i.rule + " : " + detail)));
      });
      r.warnings.forEach(function (w) { box.appendChild(el("p", "muted", w)); });
      box.hidden = false;
      say("xStatus", "");
    }));
  });

  $("xSave").addEventListener("click", function () {
    var name = $("xName").value.trim();
    var req = { file: name, sha256: name === opened.name ? opened.sha256 : "", exceptions: entries };
    run("xStatus", ["xTest", "xSave"], "Enregistrement…", call("/api/exceptions/save", req).then(function (r) {
      opened = { name: name, sha256: r.sha256 };
      dirty = false;
      signed(r.signed);
      say("xStatus", "Enregistré : " + r.path + ". À choisir dans « Tableau de bord », Options.");
      return R.loadFiles();
    }));
  });

  resetForm();
  renderEntries();
})();
