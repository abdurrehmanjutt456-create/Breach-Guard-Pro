"""A tiny fake Have I Been Pwned server, so the project can be tested without internet or an API key.

Run:  python3 tests/mock_hibp.py            (listens on http://127.0.0.1:9001)
Then start the server with:
  PWNED_BASE_URL=http://127.0.0.1:9001 HIBP_BASE_URL=http://127.0.0.1:9001/api/v3 HIBP_API_KEY=testkey ./breachguard
"""
import hashlib, json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

LEAKED_PASSWORDS = {"password123": 241584, "Summer2020!": 777}   # password -> times seen in leaks

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # keep the console quiet
        pass

    def reply(self, code, body, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path.startswith("/range/"):
            prefix = path[len("/range/"):].upper()
            lines = ["0018A45C4D1DEF81644B54AB7F969B88D65:0"]  # padding row
            for pw, count in LEAKED_PASSWORDS.items():
                h = hashlib.sha1(pw.encode()).hexdigest().upper()
                if h.startswith(prefix):
                    lines.append(f"{h[5:]}:{count}")
            return self.reply(200, "\r\n".join(lines) + "\r\n", "text/plain")
        if path.startswith("/api/v3/breachedaccount/"):
            if self.headers.get("hibp-api-key") != "testkey":
                return self.reply(401, '{"statusCode":401,"message":"Access denied"}')
            email = unquote(path.split("/")[-1]).lower()
            if "ratelimit" in email:
                return self.reply(429, '{"statusCode":429,"message":"Rate limit exceeded"}')
            if "pwned" in email:
                return self.reply(200, json.dumps([
                    {"Name": "Adobe", "Title": "Adobe", "BreachDate": "2013-10-04", "DataClasses": ["Email addresses", "Password hints", "Passwords"]},
                    {"Name": "LinkedIn", "Title": "LinkedIn", "BreachDate": "2012-05-05", "DataClasses": ["Email addresses", "Passwords"]},
                ]))
            return self.reply(404, '{"statusCode":404,"message":"Not found"}')
        self.reply(404, "{}")

if __name__ == "__main__":
    print("Mock Have I Been Pwned server on http://127.0.0.1:9001")
    HTTPServer(("127.0.0.1", 9001), Handler).serve_forever()
