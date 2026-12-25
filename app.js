/* Breach Guard Pro - dashboard (plain JavaScript, no libraries).
   All text is put on the page with textContent, so nothing a user types can run as code. */
(function () {
  "use strict";

  // ---------- tiny helpers ----------
  var app = document.getElementById("app");
  var state = { token: null, user: null };
  try { state.token = localStorage.getItem("bg_token"); } catch (e) { /* storage blocked */ }

  function h(tag, attrs) {
    var node = document.createElement(tag);
    attrs = attrs || {};
    Object.keys(attrs).forEach(function (k) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) return;
      if (k === "class") node.className = v;
      else if (k.slice(0, 2) === "on") node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v === true ? "" : v);
    });
    for (var i = 2; i < arguments.length; i++) add(node, arguments[i]);
    return node;
  }
  function add(node, child) {
    if (child === null || child === undefined || child === false) return;
    if (Array.isArray(child)) { child.forEach(function (c) { add(node, c); }); return; }
    node.appendChild(child.nodeType ? child : document.createTextNode(String(child)));
  }
  var SVGNS = "http://www.w3.org/2000/svg";
  function s(tag, attrs) {
    var node = document.createElementNS(SVGNS, tag);
    Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, attrs[k]); });
    for (var i = 2; i < arguments.length; i++) add(node, arguments[i]);
    return node;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function cap(t) { return t ? t.charAt(0).toUpperCase() + t.slice(1) : ""; }
  function plural(n, one, many) { return n + " " + (n === 1 ? one : many); }
  function prefersReducedMotion() { return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches; }

  function api(path, opts) {
    opts = opts || {};
    var headers = { "Content-Type": "application/json" };
    if (state.token) headers.Authorization = "Bearer " + state.token;
    return fetch(path, { method: opts.method || "GET", headers: headers, body: opts.body ? JSON.stringify(opts.body) : undefined })
      .then(function (res) {
        var type = res.headers.get("Content-Type") || "";
        if (opts.raw && res.ok) return res.blob();
        return (type.indexOf("json") >= 0 ? res.json() : res.text()).then(function (data) {
          if (res.status === 401 && state.token && path.indexOf("/api/auth/login") < 0) { signOut(); throw new Error("Your session ended. Please log in again."); }
          if (!res.ok) throw new Error((data && data.error) || "Request failed (" + res.status + ").");
          return data;
        });
      });
  }
  function signOut() {
    state.token = null; state.user = null;
    try { localStorage.removeItem("bg_token"); } catch (e) { /* ignore */ }
    location.hash = "";
    renderAuth();
  }
  function message(kind, text) { return h("p", { class: "msg " + kind, role: kind === "error" ? "alert" : "status" }, text); }
  function showError(box, err) { clear(box); box.appendChild(message("error", err.message || String(err))); }

  // ---------- sign in / sign up ----------
  function renderAuth() {
    var mode = "login";
    var box = h("div");
    function draw() {
      clear(box);
      var out = h("div", { "aria-live": "polite" });
      var email = h("input", { type: "email", id: "f-email", autocomplete: "email", required: true });
      var pw = h("input", { type: "password", id: "f-pw", autocomplete: mode === "login" ? "current-password" : "new-password", required: true, minlength: mode === "login" ? null : "8" });
      var user = h("input", { type: "text", id: "f-user", autocomplete: "username", required: true, minlength: "3", maxlength: "32" });
      var btn = h("button", { class: "btn", type: "submit" }, mode === "login" ? "Log in" : "Create account");
      var form = h("form", { novalidate: true },
        mode === "signup" ? h("label", { class: "field" }, h("span", null, "Username"), user) : null,
        h("label", { class: "field" }, h("span", null, "E-mail"), email),
        h("label", { class: "field" }, h("span", null, "Password"), pw),
        mode === "signup" ? h("p", { class: "muted small" }, "Use 12 or more characters with letters, digits and symbols.") : null,
        btn);
      form.addEventListener("submit", function (ev) {
        ev.preventDefault();
        clear(out); btn.disabled = true;
        var body = { email: email.value.trim(), password: pw.value };
        if (mode === "signup") body.username = user.value.trim();
        api(mode === "login" ? "/api/auth/login" : "/api/auth/signup", { method: "POST", body: body })
          .then(function (d) {
            state.token = d.token; state.user = d.user;
            try { localStorage.setItem("bg_token", d.token); } catch (e) { /* ignore */ }
            state.notice = d.message ? { kind: "warn", text: d.message } : null;
            location.hash = "#/overview";
            start();
          })
          .catch(function (e) { showError(out, e); btn.disabled = false; });
      });
      var tabs = h("div", { class: "tabs", role: "tablist" },
        ["login", "signup"].map(function (m) {
          return h("button", { class: "tab", role: "tab", type: "button", "aria-selected": String(m === mode),
            onclick: function () { mode = m; draw(); } }, m === "login" ? "Log in" : "Create account");
        }));
      box.appendChild(tabs); box.appendChild(out); box.appendChild(form);
    }
    draw();
    clear(app);
    app.appendChild(h("div", { class: "auth" },
      h("section", { class: "auth-intro" },
        h("h1", null, "Find out about a data breach before it costs you."),
        h("p", null, "Breach Guard Pro checks your e-mail addresses and passwords against known leaks, watches your logins for anything unusual, and tells you exactly what to do."),
        h("ul", null,
          h("li", null, "Your password is never stored. Only a salted hash is kept."),
          h("li", null, "Password leak checks send just 5 characters of a hash, never the password."),
          h("li", null, "Built for students, staff and small teams."))),
      h("section", { class: "auth-form" }, box)));
  }

  // ---------- shell ----------
  var views = [
    ["overview", "Overview"], ["emails", "E-mails"], ["password", "Password check"],
    ["activity", "Activity"], ["tips", "Security tips"]
  ];
  function shell(route, content) {
    var items = views.slice();
    if (state.user && state.user.role === "admin") items.push(["admin", "Admin"]);
    clear(app);
    app.appendChild(h("div", null,
      h("header", { class: "topbar" }, h("div", { class: "topbar-in" },
        h("span", { class: "brand" }, "Breach Guard Pro"),
        h("nav", { class: "nav", "aria-label": "Main" }, items.map(function (v) {
          return h("a", { href: "#/" + v[0], "aria-current": v[0] === route ? "page" : null }, v[1]);
        })),
        h("div", { class: "who" }, h("span", null, state.user.username),
          h("button", { class: "btn ghost tiny", type: "button", onclick: signOut }, "Log out")))),
      h("main", { id: "main" }, content)));
  }
  function head(title, sub, extra) {
    return h("div", { class: "page-head" }, h("div", null, h("h1", null, title), sub ? h("p", null, sub) : null), extra || null);
  }
  function loading() { return h("p", { class: "muted" }, "Loading..."); }

  // ---------- overview with the risk gauge ----------
  function polar(score, r) {
    var a = Math.PI * (1 - score / 100);
    return [150 + r * Math.cos(a), 150 - r * Math.sin(a)];
  }
  function arc(from, to, r) {
    var p0 = polar(from, r), p1 = polar(to, r);
    return "M" + p0[0].toFixed(2) + " " + p0[1].toFixed(2) + " A" + r + " " + r + " 0 0 1 " + p1[0].toFixed(2) + " " + p1[1].toFixed(2);
  }
  function gauge(score, level) {
    var needle = s("line", { x1: "150", y1: "150", x2: "50", y2: "150", stroke: "#16202b", "stroke-width": "4", "stroke-linecap": "round" });
    var scoreText = s("text", { x: "150", y: "204", "text-anchor": "middle", class: "gauge-score" }, "0");
    var svg = s("svg", { viewBox: "0 0 300 215", class: "gauge", role: "img", "aria-label": "Risk score " + score + " out of 100, " + level + " risk" },
      s("path", { d: arc(0, 30, 120), stroke: "#1e8a6e", "stroke-width": "16", fill: "none" }),
      s("path", { d: arc(30, 60, 120), stroke: "#d8960f", "stroke-width": "16", fill: "none" }),
      s("path", { d: arc(60, 100, 120), stroke: "#c4392f", "stroke-width": "16", fill: "none" }),
      needle,
      s("circle", { cx: "150", cy: "150", r: "9", fill: "#16202b" }),
      scoreText,
      s("text", { x: "30", y: "172", "text-anchor": "middle", class: "gauge-of" }, "0"),
      s("text", { x: "270", y: "172", "text-anchor": "middle", class: "gauge-of" }, "100"));
    // The needle sweeps once when the page opens.
    var duration = prefersReducedMotion() ? 0 : 1000, t0 = null;
    function setTo(v) {
      var p = polar(v, 96);
      needle.setAttribute("x2", p[0].toFixed(2)); needle.setAttribute("y2", p[1].toFixed(2));
      scoreText.textContent = String(Math.round(v));
    }
    function step(ts) {
      if (t0 === null) t0 = ts;
      var k = Math.min(1, (ts - t0) / duration), eased = 1 - Math.pow(1 - k, 3);
      setTo(score * eased);
      if (k < 1) requestAnimationFrame(step);
    }
    if (duration === 0) setTo(score); else requestAnimationFrame(step);
    return svg;
  }

  function activityChart(days) {
    var W = 640, H = 200, left = 28, bottom = 28, top = 10, maxV = 1;
    days.forEach(function (d) { maxV = Math.max(maxV, d.success + d.failed); });
    var plotH = H - bottom - top, slot = (W - left) / days.length, bw = Math.min(46, slot * 0.6);
    var svg = s("svg", { viewBox: "0 0 " + W + " " + H, class: "chart", role: "img", "aria-label": "Logins in the last 7 days" });
    [0, Math.ceil(maxV / 2), maxV].forEach(function (t) {
      var y = top + plotH - (t / maxV) * plotH;
      svg.appendChild(s("line", { x1: left, x2: W, y1: y, y2: y, stroke: "#d3dae2", "stroke-width": "1" }));
      svg.appendChild(s("text", { x: left - 6, y: y + 4, "text-anchor": "end" }, String(t)));
    });
    days.forEach(function (d, i) {
      var x = left + i * slot + (slot - bw) / 2, base = top + plotH;
      var hs = (d.success / maxV) * plotH, hf = (d.failed / maxV) * plotH;
      var g = s("g", {}, s("title", {}, d.day + ": " + plural(d.success, "successful login", "successful logins") + ", " + plural(d.failed, "failed login", "failed logins")));
      if (hs > 0) g.appendChild(s("rect", { x: x, y: base - hs, width: bw, height: hs, fill: "#16202b" }));
      if (hf > 0) g.appendChild(s("rect", { x: x, y: base - hs - hf, width: bw, height: hf, fill: "#c4392f" }));
      g.appendChild(s("text", { x: x + bw / 2, y: H - 8, "text-anchor": "middle" }, d.day));
      svg.appendChild(g);
    });
    return h("div", null, svg, h("div", { class: "legend" },
      h("span", null, h("i", { class: "ok" }), "Successful logins"),
      h("span", null, h("i", { class: "bad" }), "Failed logins")));
  }

  function alertRows(list) {
    if (!list.length) return h("p", { class: "empty" }, "No alerts. You will see a message here as soon as something looks wrong.");
    return h("div", null, list.map(function (a) {
      return h("div", { class: "alert-row" }, h("span", { class: "tag " + a.severity }, cap(a.severity)),
        h("span", null, a.message), h("span", { class: "when" }, a.time));
    }));
  }

  function downloadReport() {
    api("/api/report", { raw: true }).then(function (blob) {
      var url = URL.createObjectURL(blob);
      var a = h("a", { href: url, download: "breach-guard-report.txt" });
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
    }).catch(function (e) { alert(e.message); });
  }

  function viewOverview() {
    var box = h("div", null, loading());
    api("/api/dashboard").then(function (d) {
      var r = d.risk;
      var notes = { low: "Nothing urgent. Keep it up.", medium: "A few things need your attention.", high: "Act now. See the advice below." };
      clear(box);
      if (state.notice) { box.appendChild(message(state.notice.kind, state.notice.text)); state.notice = null; }
      box.appendChild(h("section", { class: "overview" },
        h("div", { class: "gauge-box" }, gauge(r.score, r.level),
          h("div", { class: "gauge-level level-" + r.level }, cap(r.level) + " risk"),
          h("p", { class: "gauge-note" }, notes[r.level])),
        h("div", null,
          h("h2", null, "What is driving your score"),
          h("ul", { class: "ledger" }, r.factors.map(function (f) {
            var bar = h("span", { class: "bar" + (f.points === 0 ? " zero" : "") }, h("i"));
            var maxPts = { "Breached e-mails": 36, "Failed logins (24 hours)": 15, "New locations (7 days)": 16, "Unusual hours (7 days)": 12, "Password": 21 }[f.name] || 36;
            bar.firstChild.style.width = Math.round(f.points / maxPts * 100) + "%";
            return h("li", null, h("span", { class: "name" }, f.name), h("span", { class: "pts" }, "+" + f.points),
              h("span", { class: "detail" }, f.detail), bar);
          })),
          h("dl", { class: "counts" },
            h("div", null, h("dt", null, "Monitored e-mails"), h("dd", null, d.counts.monitored_emails)),
            h("div", null, h("dt", null, "Breached"), h("dd", null, d.counts.breached_emails)),
            h("div", null, h("dt", null, "Alerts this week"), h("dd", null, d.counts.alerts_7d)),
            h("div", null, h("dt", null, "Failed logins today"), h("dd", null, d.counts.failed_24h))))));
      box.appendChild(h("section", { class: "section two" },
        h("div", null, h("h2", null, "What to do next"), h("ul", { class: "advice" }, d.advice.map(function (a) { return h("li", null, a); }))),
        h("div", null, h("h2", null, "Logins, last 7 days"), activityChart(d.activity))));
      box.appendChild(h("section", { class: "section" }, h("h2", null, "Latest alerts"), alertRows(d.recent_alerts)));
    }).catch(function (e) { showError(box, e); });
    return box;
  }

  // ---------- e-mails ----------
  function breachList(breaches) {
    return h("ul", { class: "advice" }, breaches.map(function (b) {
      return h("li", null, h("strong", null, b.title || b.name), b.date ? " (" + b.date + ")" : "",
        b.data && b.data.length ? ": leaked " + b.data.join(", ").toLowerCase() : "");
    }));
  }
  function viewEmails() {
    var box = h("div"), listBox = h("div", null, loading()), out = h("div", { "aria-live": "polite" }), quickOut = h("div", { "aria-live": "polite" });
    function refresh() {
      api("/api/emails").then(function (d) {
        clear(listBox);
        if (!d.emails.length) { listBox.appendChild(h("p", { class: "empty" }, "You are not monitoring any e-mail yet. Add one above and it is checked straight away.")); return; }
        listBox.appendChild(h("ul", { class: "list" }, d.emails.map(function (e) {
          var bad = e.breach_count > 0;
          return h("li", null,
            h("span", null, h("strong", null, e.email), " ", h("span", { class: "tag " + (bad ? "high" : "ok") }, bad ? plural(e.breach_count, "breach", "breaches") : "No breaches"),
              e.mode === "demo" ? h("span", { class: "tag neutral" }, "demo data") : null),
            h("span", { class: "sub" }, bad ? e.summary : (e.last_checked ? "Last checked " + e.last_checked : "Not checked yet")),
            h("span", { class: "actions" },
              h("button", { class: "btn ghost tiny", type: "button", onclick: function (ev) {
                ev.target.disabled = true;
                api("/api/emails/" + e.id + "/recheck", { method: "POST" }).then(function () { clear(out); refresh(); })
                  .catch(function (err) { showError(out, err); ev.target.disabled = false; });
              } }, "Check again"),
              h("button", { class: "btn danger tiny", type: "button", onclick: function () {
                if (!confirm("Stop monitoring " + e.email + "?")) return;
                api("/api/emails/" + e.id, { method: "DELETE" }).then(refresh).catch(function (err) { showError(out, err); });
              } }, "Remove")));
        })));
      }).catch(function (e) { showError(listBox, e); });
    }
    var email = h("input", { type: "email", placeholder: "name@example.com", "aria-label": "E-mail address to monitor", required: true });
    var form = h("form", { class: "inline-form", novalidate: true }, email, h("button", { class: "btn", type: "submit" }, "Add and check"));
    form.addEventListener("submit", function (ev) {
      ev.preventDefault(); clear(out);
      api("/api/emails", { method: "POST", body: { email: email.value.trim() } }).then(function (d) {
        email.value = "";
        if (!d.check.ok) out.appendChild(message("warn", "Added, but the check did not finish: " + d.check.error));
        else if (d.check.count > 0) out.appendChild(message("error", d.email + " was found in " + plural(d.check.count, "breach", "breaches") + ". Change the password on every site that used it."));
        else out.appendChild(message("ok", d.email + " was not found in any known breach."));
        refresh();
      }).catch(function (e) { showError(out, e); });
    });
    var qEmail = h("input", { type: "email", placeholder: "Check any address once", "aria-label": "E-mail address for a one-time check", required: true });
    var qForm = h("form", { class: "inline-form", novalidate: true }, qEmail, h("button", { class: "btn ghost", type: "submit" }, "Check once"));
    qForm.addEventListener("submit", function (ev) {
      ev.preventDefault(); clear(quickOut);
      api("/api/breach/check", { method: "POST", body: { email: qEmail.value.trim() } }).then(function (d) {
        if (d.count === 0) quickOut.appendChild(message("ok", d.email + " was not found in any known breach."));
        else quickOut.appendChild(h("div", null, message("error", d.email + " was found in " + plural(d.count, "breach", "breaches") + (d.mode === "demo" ? " (demo data)." : ".")), breachList(d.breaches)));
      }).catch(function (e) { showError(quickOut, e); });
    });
    box.appendChild(head("E-mail monitoring", "Add up to 5 addresses. We check them against known breaches and alert you when something new appears."));
    box.appendChild(form); box.appendChild(out);
    box.appendChild(h("section", { class: "section" }, h("h2", null, "Monitored addresses"), listBox));
    box.appendChild(h("section", { class: "section" }, h("h2", null, "Quick check"), h("p", { class: "muted" }, "Look up any address without saving it."), qForm, quickOut));
    refresh();
    return box;
  }

  // ---------- password checker ----------
  function viewPassword() {
    var out = h("div", { "aria-live": "polite" }), timer = null, seq = 0;
    var meterFill = h("i"), meter = h("div", { class: "meter", "aria-hidden": "true" }, meterFill);
    var input = h("input", { type: "password", id: "pw-check", autocomplete: "off", maxlength: "128", "aria-label": "Password to check" });
    var toggle = h("button", { class: "btn ghost", type: "button", "aria-pressed": "false", onclick: function () {
      var show = input.type === "password"; input.type = show ? "text" : "password";
      toggle.textContent = show ? "Hide" : "Show"; toggle.setAttribute("aria-pressed", String(show));
    } }, "Show");
    function run() {
      var my = ++seq, value = input.value;
      if (!value) { clear(out); meterFill.style.width = "0"; return; }
      api("/api/password/check", { method: "POST", body: { password: value } }).then(function (d) {
        if (my !== seq) return;
        meterFill.className = d.level === "strong" ? "strong" : (d.level === "medium" ? "medium" : "");
        meterFill.style.width = Math.max(6, d.score) + "%";
        clear(out);
        out.appendChild(h("p", null, h("strong", null, "Strength: " + cap(d.level)), " (" + d.score + " out of 100)"));
        if (d.leak.checked) {
          out.appendChild(d.leak.count > 0
            ? message("error", "This password appears " + d.leak.count.toLocaleString() + " times in known leaks. Do not use it.")
            : message("ok", "This password was not found in any known leak."));
        } else out.appendChild(message("warn", "The leak check could not run. " + (d.leak.error || "")));
        if (d.issues.length) out.appendChild(h("ul", { class: "issues" }, d.issues.map(function (i) { return h("li", null, i); })));
      }).catch(function (e) { if (my === seq) showError(out, e); });
    }
    input.addEventListener("input", function () { clearTimeout(timer); timer = setTimeout(run, 450); });
    return h("div", null,
      head("Password check", "Type a password to see how strong it is and whether it has been leaked."),
      h("div", { class: "pw-row" }, input, toggle), meter, out,
      h("p", { class: "muted small" }, "Your password is not saved. The leak check sends only the first 5 characters of its SHA-1 hash, so the leak database never sees the password."));
  }

  // ---------- activity ----------
  function viewActivity() {
    var box = h("div", null, head("Activity", "Every login attempt on your account and every alert it raised."), loading());
    Promise.all([api("/api/logins"), api("/api/alerts")]).then(function (res) {
      box.removeChild(box.lastChild);
      var logins = res[0].logins, alerts = res[1].alerts;
      box.appendChild(h("section", null, h("h2", null, "Alerts"), alertRows(alerts)));
      box.appendChild(h("section", { class: "section" }, h("h2", null, "Login history"),
        logins.length ? h("div", { class: "table-wrap" }, h("table", null,
          h("thead", null, h("tr", null, h("th", null, "Time"), h("th", null, "IP address"), h("th", null, "Result"))),
          h("tbody", null, logins.map(function (l) {
            return h("tr", null, h("td", null, l.time), h("td", null, l.ip),
              h("td", null, h("span", { class: "tag " + (l.success ? "ok" : "failed") }, l.success ? "Success" : "Failed")));
          })))) : h("p", { class: "empty" }, "No logins recorded yet.")));
    }).catch(function (e) { showError(box, e); });
    return box;
  }

  // ---------- tips ----------
  function viewTips() {
    var tips = [
      ["Use a different password on every site", "One leak should never open all your accounts. A password manager makes this easy."],
      ["Make passwords long", "Twelve characters or more beats a short password with clever symbols."],
      ["Check your e-mail for breaches", "Add each address you use to monitoring and act when an alert appears."],
      ["Change a leaked password at once", "Change it everywhere it was used, starting with e-mail and banking."],
      ["Turn on two-step login", "A code from an app stops most attacks even if your password leaks."],
      ["Look at where you logged in", "A login from a place or hour you do not recognise needs a closer look."],
      ["Be careful with links in messages", "If a message makes you hurry, open the website yourself instead of clicking."],
      ["Keep devices updated", "Updates close the holes attackers use. Turn on automatic updates."]
    ];
    return h("div", null, head("Security tips", "Small habits that prevent most account break-ins."),
      h("ol", { class: "tips" }, tips.map(function (t) { return h("li", null, h("strong", null, t[0]), t[1]); })));
  }

  // ---------- admin ----------
  function viewAdmin() {
    var box = h("div", null, head("Admin panel", "Manage users and watch for problems across the system."), loading());
    var out = h("div", { "aria-live": "polite" });
    function load() {
      Promise.all([api("/api/admin/stats"), api("/api/admin/users"), api("/api/admin/alerts")]).then(function (res) {
        while (box.children.length > 1) box.removeChild(box.lastChild);
        var st = res[0], users = res[1].users, alerts = res[2].alerts;
        box.appendChild(out);
        box.appendChild(h("dl", { class: "counts" },
          h("div", null, h("dt", null, "Users"), h("dd", null, st.users)),
          h("div", null, h("dt", null, "Blocked"), h("dd", null, st.blocked)),
          h("div", null, h("dt", null, "Alerts (24 h)"), h("dd", null, st.alerts_24h)),
          h("div", null, h("dt", null, "Failed logins (24 h)"), h("dd", null, st.failed_logins_24h)),
          h("div", null, h("dt", null, "Breached e-mails"), h("dd", null, st.breached_emails))));
        box.appendChild(h("section", { class: "section" }, h("h2", null, "Users"), h("div", { class: "table-wrap" }, h("table", null,
          h("thead", null, h("tr", null, ["User", "Role", "Risk", "Last login", "Status", ""].map(function (t) { return h("th", null, t); }))),
          h("tbody", null, users.map(function (u) {
            var self = u.id === state.user.id;
            return h("tr", null,
              h("td", null, h("strong", null, u.username), h("br"), h("span", { class: "muted small" }, u.email)),
              h("td", null, cap(u.role)),
              h("td", null, h("span", { class: "tag " + u.risk_level }, u.risk_score + " " + u.risk_level)),
              h("td", null, u.last_login || "Never"),
              h("td", null, u.blocked ? h("span", { class: "tag failed" }, "Blocked") : h("span", { class: "tag ok" }, "Active")),
              h("td", null, self ? h("span", { class: "muted small" }, "You") : h("span", { class: "actions" },
                h("button", { class: "btn ghost tiny", type: "button", onclick: function () {
                  api("/api/admin/users/" + u.id + "/block", { method: "POST", body: { blocked: !u.blocked } }).then(load).catch(function (e) { clear(out); showError(out, e); });
                } }, u.blocked ? "Unblock" : "Block"), " ",
                h("button", { class: "btn danger tiny", type: "button", onclick: function () {
                  if (!confirm("Delete " + u.username + " and all of their data? This cannot be undone.")) return;
                  api("/api/admin/users/" + u.id, { method: "DELETE" }).then(load).catch(function (e) { clear(out); showError(out, e); });
                } }, "Delete"))));
          }))))));
        box.appendChild(h("section", { class: "section" }, h("h2", null, "Recent alerts, all users"),
          alerts.length ? h("div", { class: "table-wrap" }, h("table", null,
            h("thead", null, h("tr", null, ["Time", "User", "Severity", "Message", "E-mailed"].map(function (t) { return h("th", null, t); }))),
            h("tbody", null, alerts.map(function (a) {
              return h("tr", null, h("td", null, a.created_at), h("td", null, a.username), h("td", null, h("span", { class: "tag " + a.severity }, cap(a.severity))),
                h("td", null, a.message), h("td", null, a.emailed ? "Yes" : "No"));
            })))) : h("p", { class: "empty" }, "No alerts yet.")));
      }).catch(function (e) { showError(box, e); });
    }
    load();
    return box;
  }

  // ---------- routing ----------
  var builders = { overview: viewOverview, emails: viewEmails, password: viewPassword, activity: viewActivity, tips: viewTips, admin: viewAdmin };
  function route() {
    if (!state.user) return;
    var name = (location.hash.replace(/^#\/?/, "") || "overview").split("/")[0];
    if (!builders[name] || (name === "admin" && state.user.role !== "admin")) name = "overview";
    var content = builders[name]();
    if (name === "overview") {
      content = h("div", null,
        head("Overview", "Your account at a glance, " + state.user.username + ".",
          h("button", { class: "btn", type: "button", onclick: downloadReport }, "Download security report")),
        content);
    }
    shell(name, content);
    window.scrollTo(0, 0);
  }
  function start() {
    if (!state.token) return renderAuth();
    api("/api/auth/me").then(function (d) { state.user = d.user; route(); }).catch(function () { signOut(); });
  }
  window.addEventListener("hashchange", route);
  start();
})();
