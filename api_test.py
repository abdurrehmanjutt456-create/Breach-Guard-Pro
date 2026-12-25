"""End-to-end API test for Breach Guard Pro.

Start first:  MariaDB/MySQL, tests/mock_hibp.py, and the server (see README, "Testing").
Run:          python3 tests/api_test.py [http://localhost:8080]
"""
import json, sys, time, urllib.request, urllib.error

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"
ADMIN = ("admin@breachguard.local", "Admin@12345")
passed = failed = 0

def call(method, path, body=None, token=None, ip=None):
    req = urllib.request.Request(BASE + path, method=method)
    if body is not None:
        req.data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    if token: req.add_header("Authorization", "Bearer " + token)
    if ip: req.add_header("X-Forwarded-For", ip)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read().decode()
            ctype = r.headers.get("Content-Type", "")
            return r.status, (json.loads(raw) if "json" in ctype else raw)
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw

def check(name, cond, extra=""):
    global passed, failed
    if cond: passed += 1; print(f"  PASS  {name}")
    else: failed += 1; print(f"  FAIL  {name}  {extra}")

stamp = str(int(time.time()))[-6:]
email = f"student{stamp}@uw.test.pk"
pw = "Tr1cky-Horse#Battery9"

print("Module 1 - sign up, login, tokens")
s, r = call("POST", "/api/auth/signup", {"username": "ab", "email": email, "password": pw});            check("short username rejected", s == 400)
s, r = call("POST", "/api/auth/signup", {"username": "student", "email": "nope", "password": pw});       check("bad e-mail rejected", s == 400)
s, r = call("POST", "/api/auth/signup", {"username": "student", "email": email, "password": "short"});   check("short password rejected", s == 400)
s, r = call("POST", "/api/auth/signup", {"username": "student", "email": email, "password": pw});        check("sign up works", s == 201 and "token" in r, r)
check("strong password marked strong", r.get("password_status") == "strong", r)
s, r2 = call("POST", "/api/auth/signup", {"username": "student", "email": email, "password": pw});       check("duplicate e-mail rejected", s == 409)
s, r3 = call("POST", "/api/auth/signup", {"username": "leaky", "email": f"leaky{stamp}@uw.test.pk", "password": "password123"})
check("leaked password detected at sign up", s == 201 and r3.get("password_status") == "leaked", r3)
s, r = call("POST", "/api/auth/login", {"email": email, "password": "wrong-password"}, ip="10.0.0.1"); check("wrong password rejected", s == 401)
s, r = call("POST", "/api/auth/login", {"email": "' OR '1'='1", "password": "x"});                         check("SQL injection attempt rejected", s == 401)
s, r = call("POST", "/api/auth/login", {"email": email, "password": pw}, ip="10.0.0.1");                   check("login works", s == 200 and "token" in r)
token = r.get("token", "")
s, r = call("GET", "/api/auth/me");                                  check("no token -> 401", s == 401)
s, r = call("GET", "/api/auth/me", token="abc.def.ghi");             check("fake token -> 401", s == 401)
s, r = call("GET", "/api/auth/me", token=token[:-3] + "xyz");        check("tampered token -> 401", s == 401)
s, r = call("GET", "/api/auth/me", token=token);                     check("valid token -> user", s == 200 and r["user"]["email"] == email)
s, r = call("GET", "/api/admin/users", token=token);                 check("normal user blocked from admin API", s == 403)

print("Module 2 - password checker and breach checker")
s, r = call("POST", "/api/password/check", {"password": "abc"});     check("weak password reported", s == 200 and r["level"] == "weak" and r["issues"])
s, r = call("POST", "/api/password/check", {"password": "password123"}); check("leaked password reported", r["leak"]["checked"] and r["leak"]["count"] > 1000, r)
s, r = call("POST", "/api/password/check", {"password": pw});        check("strong password, no leak", r["level"] == "strong" and r["leak"]["count"] == 0, r)
s, r = call("POST", "/api/breach/check", {"email": "someone.pwned@x.com"}, token=token); check("breach check finds breaches", s == 200 and r["count"] == 2, r)
s, r = call("POST", "/api/breach/check", {"email": "clean@x.com"}, token=token);          check("clean e-mail has no breaches", s == 200 and r["count"] == 0)
s, r = call("POST", "/api/breach/check", {"email": "ratelimit@x.com"}, token=token);      check("API rate limit shown as error", s == 502)
s, r = call("POST", "/api/emails", {"email": "my.pwned@x.com"}, token=token);             check("monitor e-mail (breached)", s == 201 and r["check"]["count"] == 2, r)
eid = r.get("id")
s, r = call("POST", "/api/emails", {"email": "my.pwned@x.com"}, token=token);             check("duplicate monitored e-mail rejected", s == 409)
s, r = call("POST", "/api/emails", {"email": "clean.one@x.com"}, token=token);            check("monitor e-mail (clean)", s == 201 and r["check"]["count"] == 0)
s, r = call("POST", f"/api/emails/{eid}/recheck", token=token);                           check("recheck works", s == 200 and r["count"] == 2)
for i in range(3): call("POST", "/api/emails", {"email": f"extra{i}@x.com"}, token=token)
s, r = call("POST", "/api/emails", {"email": "sixth@x.com"}, token=token);                check("limit of 5 monitored e-mails", s == 400)
s, r = call("GET", "/api/emails", token=token);                                           check("list monitored e-mails", s == 200 and len(r["emails"]) == 5)

print("Module 3 - login monitor, alerts, risk score")
for i in range(5): call("POST", "/api/auth/login", {"email": email, "password": "bad" + str(i)}, ip="10.0.0.1")
s, r = call("GET", "/api/alerts", token=token)
types = {a["type"] for a in r["alerts"]}
check("alert: breach found", "breach_found" in types, types)
check("alert: many failed logins", "failed_logins" in types, types)
s, r = call("POST", "/api/auth/login", {"email": email, "password": pw}, ip="10.0.0.1")
s, r = call("GET", "/api/alerts", token=token); types = {a["type"] for a in r["alerts"]}
check("alert: success after failures", "login_after_failures" in types, types)
s, r = call("POST", "/api/auth/login", {"email": email, "password": pw}, ip="203.0.113.7")
s, r = call("GET", "/api/alerts", token=token); types = {a["type"] for a in r["alerts"]}
check("alert: login from new IP", "new_location" in types, types)
s, r = call("GET", "/api/logins", token=token); check("login history saved", s == 200 and len(r["logins"]) >= 8 and any(not l["success"] for l in r["logins"]))

print("Module 4 - dashboard and report")
s, r = call("GET", "/api/dashboard", token=token)
check("dashboard loads", s == 200 and "risk" in r, r)
check("risk score is 0-100 and not zero", 0 < r["risk"]["score"] <= 100, r["risk"])
check("risk level matches score", r["risk"]["level"] == ("low" if r["risk"]["score"] < 30 else "medium" if r["risk"]["score"] < 60 else "high"))
check("activity has 7 days", len(r["activity"]) == 7)
check("advice given", len(r["advice"]) >= 1)
check("counts correct", r["counts"]["monitored_emails"] == 5 and r["counts"]["breached_emails"] == 1, r["counts"])
s, rep = call("GET", "/api/report", token=token)
check("report downloads", s == 200 and "RISK SCORE" in rep and email in rep)
check("report has no password text", pw not in rep and "pbkdf2" not in rep)
leaky_token = call("POST", "/api/auth/login", {"email": f"leaky{stamp}@uw.test.pk", "password": "password123"})[1].get("token", "")
s, d = call("GET", "/api/dashboard", token=leaky_token)
check("leaked password adds risk and advice", d["risk"]["score"] >= 21 and any("Change your password" in a for a in d["advice"]), d["risk"])

print("Module 1 - admin panel")
s, r = call("POST", "/api/auth/login", {"email": ADMIN[0], "password": ADMIN[1]}); check("admin login", s == 200 and r["user"]["role"] == "admin", r)
at = r.get("token", "")
s, r = call("GET", "/api/admin/users", token=at);  users = r.get("users", []); check("admin lists users", s == 200 and len(users) >= 3)
mine = next((u for u in users if u["email"] == email), None)
leaky = next((u for u in users if u["email"].startswith("leaky" + stamp)), None)
check("user list has risk score", mine is not None and "risk_score" in mine)
s, r = call("GET", "/api/admin/stats", token=at);  check("admin stats", s == 200 and r["users"] >= 3, r)
s, r = call("GET", "/api/admin/alerts", token=at); check("admin sees alerts", s == 200 and len(r["alerts"]) >= 1)
s, r = call("POST", f"/api/admin/users/{mine['id']}/block", {"blocked": True}, token=at); check("admin blocks user", s == 200)
s, r = call("POST", "/api/auth/login", {"email": email, "password": pw});   check("blocked user cannot log in", s == 403)
s, r = call("GET", "/api/auth/me", token=token);                            check("blocked user's old token stops working", s == 401)
s, r = call("POST", f"/api/admin/users/{mine['id']}/block", {"blocked": False}, token=at); check("admin unblocks user", s == 200)
s, r = call("POST", "/api/auth/login", {"email": email, "password": pw});   check("unblocked user can log in", s == 200)
admin_id = call("GET", "/api/auth/me", token=at)[1]["user"]["id"]
s, r = call("POST", f"/api/admin/users/{admin_id}/block", {"blocked": True}, token=at); check("admin cannot block self", s == 400)
s, r = call("DELETE", f"/api/admin/users/{admin_id}", token=at);            check("admin cannot delete self", s == 400)
s, r = call("DELETE", f"/api/admin/users/{leaky['id']}", token=at);         check("admin deletes user", s == 200)
s, r = call("DELETE", f"/api/admin/users/{leaky['id']}", token=at);         check("deleting twice gives 404", s == 404)

print("Web pages")
s, page = call("GET", "/");  check("dashboard page is served", s == 200 and "Breach Guard Pro" in page)
s, _ = call("GET", "/assets/app.js");   check("app.js is served", s == 200)
s, _ = call("GET", "/assets/app.css");  check("app.css is served", s == 200)
s, _ = call("GET", "/assets/..%2F..%2Fetc%2Fpasswd"); check("path traversal blocked", s == 404)

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
