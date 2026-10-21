"""A tiny relying party for the `demo` example: code flow with PKCE, token view, refresh, logout.

Run `cargo run -p kc-server --no-default-features --example demo` first, then this script, and
open http://localhost:3100. Standard library only; one browser session at a time.
"""

import base64
import hashlib
import html
import json
import secrets
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = 3100
APP = f"http://localhost:{PORT}"
REALM = "http://localhost:8080/t/demo/realms/main"
OIDC = f"{REALM}/protocol/openid-connect"
CLIENT_ID = "demo-app"
SCOPE = "openid profile email"

state = {"tokens": None, "pending": {}}


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def claims(jwt: str) -> dict:
    payload = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def token_request(form: dict) -> dict:
    body = urllib.parse.urlencode({**form, "client_id": CLIENT_ID}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(f"{OIDC}/token", body)) as answer:
            return json.load(answer)
    except urllib.error.HTTPError as err:
        return {"error": err.code, "body": err.read().decode()}


def page(body: str) -> bytes:
    return f"""<!doctype html><meta charset="utf-8"><title>keycloak-rs demo app</title>
<style>body{{font:15px system-ui;max-width:900px;margin:2rem auto;padding:0 1rem}}
pre{{background:#f4f4f4;padding:1rem;overflow:auto}}a.b{{display:inline-block;padding:.5rem 1rem;
margin:.2rem;background:#2563eb;color:#fff;border-radius:6px;text-decoration:none}}</style>
<h1>keycloak-rs demo app</h1>{body}""".encode()


def show(value) -> str:
    return f"<pre>{html.escape(json.dumps(value, indent=2, ensure_ascii=False))}</pre>"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(url.query))
        route = {"/": self.home, "/login": self.login, "/callback": self.callback,
                 "/refresh": self.refresh, "/logout": self.logout}.get(url.path)
        if route:
            route(query)
        else:
            self.send_error(404)

    def home(self, _):
        tokens = state["tokens"]
        if not tokens:
            return self.html('<p>Not signed in.</p><a class="b" href="/login">Sign in</a>')
        if "error" in tokens:
            return self.html(f"<p>Token request failed:</p>{show(tokens)}<a class='b' href='/login'>Sign in again</a>")
        parts = ['<a class="b" href="/refresh">Refresh tokens</a><a class="b" href="/logout">Sign out</a>']
        if "id_token" in tokens:
            parts.append(f"<h2>ID token</h2>{show(claims(tokens['id_token']))}")
        parts.append(f"<h2>Access token</h2>{show(claims(tokens['access_token']))}")
        parts.append(f"<h2>Token response</h2>{show({k: v for k, v in tokens.items() if not k.endswith('token')})}")
        self.html("".join(parts))

    def login(self, _):
        verifier, nonce = b64url(secrets.token_bytes(32)), secrets.token_urlsafe(16)
        key = secrets.token_urlsafe(16)
        state["pending"][key] = verifier
        params = {"client_id": CLIENT_ID, "response_type": "code", "redirect_uri": f"{APP}/callback",
                  "scope": SCOPE, "state": key, "nonce": nonce, "code_challenge_method": "S256",
                  "code_challenge": b64url(hashlib.sha256(verifier.encode()).digest())}
        self.redirect(f"{OIDC}/auth?{urllib.parse.urlencode(params)}")

    def callback(self, query):
        verifier = state["pending"].pop(query.get("state", ""), None)
        if "error" in query or not verifier:
            return self.html(f"<p>Login failed:</p>{show(query)}<a class='b' href='/'>Back</a>")
        state["tokens"] = token_request({"grant_type": "authorization_code", "code": query["code"],
                                         "redirect_uri": f"{APP}/callback", "code_verifier": verifier})
        self.redirect("/")

    def refresh(self, _):
        tokens = state["tokens"] or {}
        if "refresh_token" in tokens:
            state["tokens"] = token_request({"grant_type": "refresh_token",
                                             "refresh_token": tokens["refresh_token"]})
        self.redirect("/")

    def logout(self, _):
        tokens, state["tokens"] = state["tokens"] or {}, None
        params = {"client_id": CLIENT_ID, "post_logout_redirect_uri": f"{APP}/"}
        if "id_token" in tokens:
            params["id_token_hint"] = tokens["id_token"]
        self.redirect(f"{OIDC}/logout?{urllib.parse.urlencode(params)}")

    def html(self, body: str):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(page(body))

    def redirect(self, location: str):
        self.send_response(302)
        self.send_header("Location", location)
        self.end_headers()


if __name__ == "__main__":
    print(f"demo app on {APP}")
    HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
