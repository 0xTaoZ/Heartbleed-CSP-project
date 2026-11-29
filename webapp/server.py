import html
import os
import secrets
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs


def _load_secrets(path="/labcfg/secrets.env"):
    """Load KEY=VALUE lines from the shared secrets file into the environment.

    The file is generated once by the `secrets-init` service (see
    docker-compose.yml), so `docker compose up` is a one-command start with no
    manual secrets step. Real environment variables still take precedence
    (setdefault), and a missing file is fine (build/CI, or running standalone).
    """
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                os.environ.setdefault(key.strip(), val.strip())
    except OSError:
        pass


_load_secrets()

HOST = "0.0.0.0"
PORT = 8080

# The real CTF flag is injected at runtime via LAB_FLAG (from the gitignored
# shared/secrets.env). This committed default is only a placeholder, so the
# real flag is never checked into the repository.
DEMO_USER = os.environ.get("LAB_USER", "Hello")
DEMO_PASSWORD = os.environ.get("LAB_PASS", "World")
FLAG = os.environ.get("LAB_FLAG", "CTF_FLAG{replace-with-random}")

# Level 3 (session hijacking). LAB_TOKEN is the session id of a victim who is
# already signed in; LAB_FLAG_L3 is what their dashboard shows. The vulnerable
# TLS server keeps LAB_TOKEN resident in its heap, so a Heartbleed over-read
# leaks this live session. The victim is a DIFFERENT account from the level-1
# login (and has no accepted form password here), so the only way to become them
# is to steal and replay the token — no credentials, no login form, past any 2FA.
VICTIM_TOKEN = os.environ.get("LAB_TOKEN")
VICTIM_USER = "cfo@securecorp.lab"
FLAG_L3 = os.environ.get("LAB_FLAG_L3", "CTF_FLAG{session-replace-me}")

# In-memory storage simulating active server sessions on the heap
ACTIVE_SESSIONS = {}

# Pre-seed the victim's live session so it exists before the player ever logs in.
if VICTIM_TOKEN:
  ACTIVE_SESSIONS[VICTIM_TOKEN] = {"user": VICTIM_USER, "flag": FLAG_L3}


def page(title, content):
  return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)}</title>
  <style>
    body {{ background: #f1f3f5; color: #212529; font-family: Arial, sans-serif; margin: 0; }}
    main {{ background: white; border-radius: 8px; box-shadow: 0 3px 15px rgba(0,0,0,0.12); margin: 5rem auto; max-width: 520px; padding: 2rem; }}
    label {{ display: block; font-weight: bold; margin-top: 1rem; }}
    input {{ box-sizing: border-box; margin-top: 0.4rem; padding: 0.7rem; width: 100%; }}
    button {{ background: #1864ab; border: 0; border-radius: 4px; color: white; cursor: pointer; margin-top: 1.5rem; padding: 0.75rem 1.25rem; }}
    .error {{ background: #fff5f5; border-left: 4px solid #c92a2a; padding: 0.75rem; margin-top: 1rem; }}
    .success {{ background: #ebfbee; border-left: 4px solid #2b8a3e; padding: 0.75rem; margin-top: 1rem; }}
    code {{ background: #e9ecef; padding: 0.15rem 0.35rem; font-weight: bold; color: #d63384; }}
  </style>
</head>
<body>
  <main>{content}</main>
</body>
</html>
"""


def login_page(message=""):
  return page(
      "Heartbleed Lab Login",
      f"""
        <h1>Secure Corp Employee Portal</h1>
        <p>Sign in to load active session tokens and flags into server memory.</p>
        {message}
        <form method="post" action="/login">
          <label for="username">Email</label>
          <input id="username" name="username" required>
          <label for="password">Password</label>
          <input id="password" name="password" type="password" required>
          <button type="submit">Sign in to Dashboard</button>
        </form>
        """,
  )


class WebHandler(BaseHTTPRequestHandler):

  def send_html(self, content, status=200, headers=None):
    encoded = content.encode("utf-8")
    self.send_response(status)
    self.send_header("Content-Type", "text/html; charset=utf-8")
    self.send_header("Content-Length", str(len(encoded)))
    if headers:
      for k, v in headers.items():
        self.send_header(k, v)
    self.end_headers()
    self.wfile.write(encoded)

  def do_GET(self):
    if self.path == "/":
      self.send_html(login_page())
    elif self.path == "/health":
      self.send_html("ok", status=200)
    elif self.path == "/flag2.enc":
      # Level 2: the portal publishes the level-2 flag encrypted to the
      # vulnerable server's public key. Anyone can download this ciphertext;
      # only the (Heartbleed-leaked) private key can decrypt it.
      try:
        with open("/share/flag2.enc", "rb") as f:
          blob = f.read()
      except OSError:
        self.send_error(404, "level-2 ciphertext not published yet")
        return
      self.send_response(200)
      self.send_header("Content-Type", "application/octet-stream")
      self.send_header("Content-Disposition", "attachment; filename=flag2.enc")
      self.send_header("Content-Length", str(len(blob)))
      self.end_headers()
      self.wfile.write(blob)
    elif self.path == "/flag4.pcap":
      # Level 4: the portal publishes a packet capture of a victim TLS session
      # the vulnerable server recorded at boot. Anyone can download it; only the
      # (Heartbleed-leaked) private key can decrypt the RSA key-exchange session
      # inside and recover the level-4 flag.
      try:
        with open("/share/flag4.pcap", "rb") as f:
          blob = f.read()
      except OSError:
        self.send_error(404, "level-4 capture not published yet")
        return
      self.send_response(200)
      self.send_header("Content-Type", "application/vnd.tcpdump.pcap")
      self.send_header("Content-Disposition", "attachment; filename=flag4.pcap")
      self.send_header("Content-Length", str(len(blob)))
      self.end_headers()
      self.wfile.write(blob)
    elif self.path == "/dashboard":
      cookies = SimpleCookie(self.headers.get("Cookie", ""))
      session_cookie = cookies.get("session")

      if (
          not session_cookie
          or session_cookie.value not in ACTIVE_SESSIONS
      ):
        self.send_html(
            login_page(
                '<div class="error">Unauthorized. Please sign in first.</div>'
            ),
            status=401,
        )
        return

      session_data = ACTIVE_SESSIONS[session_cookie.value]
      self.send_html(
          page(
              "Dashboard",
              f"""
                <h1>Welcome, {html.escape(session_data['user'])}</h1>
                <div class="success">Session Active & Authenticated!</div>
                <p>Your secret authentication token and flag are currently resident in runtime memory:</p>
                <p><code>{html.escape(session_data['flag'])}</code></p>
                <p><a href="/logout">Sign out</a></p>
                """,
          )
      )
    elif self.path == "/logout":
      cookies = SimpleCookie(self.headers.get("Cookie", ""))
      if "session" in cookies and cookies["session"].value in ACTIVE_SESSIONS:
        del ACTIVE_SESSIONS[cookies["session"].value]
      self.send_response(303)
      self.send_header("Location", "/")
      self.send_header(
          "Set-Cookie", "session=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
      )
      self.end_headers()
    else:
      self.send_error(404)

  def do_POST(self):
    if self.path != "/login":
      self.send_error(404)
      return
    length = int(self.headers.get("Content-Length", 0))
    body = self.rfile.read(length).decode("utf-8")
    form = parse_qs(body)

    user = form.get("username", [""])[0]
    pwd = form.get("password", [""])[0]

    if user == DEMO_USER and pwd == DEMO_PASSWORD:
      # Generate a unique session token and store state in heap memory dictionary
      session_id = secrets.token_hex(16)
      ACTIVE_SESSIONS[session_id] = {
          "user": user,
          "flag": FLAG,
      }

      self.send_response(303)
      self.send_header("Location", "/dashboard")
      self.send_header(
          "Set-Cookie",
          f"session={session_id}; Path=/; HttpOnly; X-Session-Token={FLAG}",
      )
      self.end_headers()
    else:
      self.send_html(
          login_page('<div class="error">Invalid credentials.</div>'),
          status=401,
      )


if __name__ == "__main__":
  print(f"[*] Starting gamified webapp server on {HOST}:{PORT}...")
  ThreadingHTTPServer((HOST, PORT), WebHandler).serve_forever()