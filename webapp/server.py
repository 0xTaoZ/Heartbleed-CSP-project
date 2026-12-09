import html
import os
import re
import secrets
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

try:
    import markdown as _markdown_lib
except Exception:  # fallback if the package isn't installed (e.g. bare run)
    _markdown_lib = None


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

# Level 2 (session hijacking). LAB_TOKEN is the session id of a victim who is
# already signed in; LAB_FLAG_L2 is what their dashboard shows. The vulnerable
# TLS server keeps LAB_TOKEN resident in its heap, so a Heartbleed over-read
# leaks this live session. The victim is a DIFFERENT account from the level-1
# login (and has no accepted form password here), so the only way to become them
# is to steal and replay the token — no credentials, no login form, past any 2FA.
VICTIM_TOKEN = os.environ.get("LAB_TOKEN")
VICTIM_USER = "cfo@securecorp.lab"
FLAG_L2 = os.environ.get("LAB_FLAG_L2", "CTF_FLAG{session-replace-me}")

# In-memory storage simulating active server sessions on the heap
ACTIVE_SESSIONS = {}

# Pre-seed the victim's live session so it exists before the player ever logs in.
if VICTIM_TOKEN:
  ACTIVE_SESSIONS[VICTIM_TOKEN] = {"user": VICTIM_USER, "flag": FLAG_L2}


def page(title, content):
  return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)}</title>
  <style>
    body {{ background: #f1f3f5; color: #212529; font-family: Arial, sans-serif; margin: 0; }}
    .nav {{ background: #1864ab; padding: 0.75rem 1rem; }}
    .nav a {{ color: #fff; margin-right: 1.25rem; text-decoration: none; font-weight: bold; }}
    .nav a:hover {{ text-decoration: underline; }}
    .nav .brand {{ font-size: 1.05rem; margin-right: 1.75rem; }}
    main {{ background: white; border-radius: 8px; box-shadow: 0 3px 15px rgba(0,0,0,0.12); margin: 3rem auto; max-width: 520px; padding: 2rem; }}
    label {{ display: block; font-weight: bold; margin-top: 1rem; }}
    input {{ box-sizing: border-box; margin-top: 0.4rem; padding: 0.7rem; width: 100%; }}
    button {{ background: #1864ab; border: 0; border-radius: 4px; color: white; cursor: pointer; margin-top: 1.5rem; padding: 0.75rem 1.25rem; }}
    .error {{ background: #fff5f5; border-left: 4px solid #c92a2a; padding: 0.75rem; margin-top: 1rem; }}
    .success {{ background: #ebfbee; border-left: 4px solid #2b8a3e; padding: 0.75rem; margin-top: 1rem; }}
    code {{ background: #e9ecef; padding: 0.15rem 0.35rem; font-weight: bold; color: #d63384; }}
  </style>
</head>
<body>
  {NAV}
  <main>{content}</main>
</body>
</html>
"""


# --- Reading the lab docs in the browser (read-only) -----------------------
# The level briefs (challenge.md), the progression (levels/README.md) and the
# how-to are mounted read-only and rendered as HTML. solution.md is NEVER
# served: only challenge.md is reachable, via an allowlist built from real
# directories, and no path is ever constructed from raw request input.
LEVELS_DIR = "/levels"
DOCS_DIR = "/docs"


# The briefs use repo-relative links (correct on GitHub); rewrite the internal
# ones to their portal routes so they also work when rendered here.
_LINK_REWRITES = [
    (re.compile(r'href="[^"]*docs/how-to-run\.md"'), 'href="/guide"'),
    (re.compile(r'href="[^"]*levels/README\.md"'), 'href="/map"'),
]


def render_markdown(text):
  """Render trusted lab markdown to HTML (falls back to a <pre> block)."""
  if _markdown_lib is not None:
    out = _markdown_lib.markdown(
        text, extensions=["fenced_code", "tables", "sane_lists"]
    )
  else:
    out = "<pre>" + html.escape(text) + "</pre>"
  for pattern, repl in _LINK_REWRITES:
    out = pattern.sub(repl, out)
  return out


def read_text(path):
  try:
    with open(path, encoding="utf-8") as fh:
      return fh.read()
  except OSError:
    return None


def parse_level_env(path):
  text = read_text(path)
  if text is None:
    return None
  data = {}
  for line in text.splitlines():
    line = line.strip()
    if not line or line.startswith("#") or "=" not in line:
      continue
    k, v = line.split("=", 1)
    data[k.strip()] = v.strip().strip('"').strip("'")
  return data


def list_levels():
  levels = []
  try:
    names = sorted(os.listdir(LEVELS_DIR))
  except OSError:
    return levels
  for name in names:
    d = os.path.join(LEVELS_DIR, name)
    if name == "_template" or not os.path.isdir(d):
      continue
    env = parse_level_env(os.path.join(d, "level.env"))
    if env and env.get("LEVEL_ID"):
      env["_dir"] = name
      levels.append(env)
  levels.sort(key=lambda e: int(e.get("LEVEL_NUMBER") or 999))
  return levels


def challenge_path_for(level_id):
  """Map a level id from the URL to its challenge.md via an allowlist of real
  directories. Only challenge.md is ever returned — never solution.md — and
  the path is never built from raw request input."""
  for env in list_levels():
    if env.get("LEVEL_ID") == level_id:
      return os.path.join(LEVELS_DIR, env["_dir"], "challenge.md")
  return None


NAV = (
    '<nav class="nav">'
    '<a class="brand" href="/">Heartbleed CTF</a>'
    '<a href="/guide">How to run</a>'
    '<a href="/play">Challenges</a>'
    '<a href="/map">Progression</a>'
    '<a href="/portal">Portal</a>'
    "</nav>"
)


def home_page():
  body = (
      "<h1>Welcome to the Heartbleed CTF</h1>"
      "<p>A hands-on lab built around <b>CVE-2014-0160</b> (Heartbleed). You "
      "exploit a deliberately vulnerable OpenSSL 1.0.1f server to read secrets "
      "straight out of its memory — login credentials, a live session token, a "
      "vault passphrase, and the TLS private key — escalating across four "
      "levels.</p>"
      "<h2>Get started</h2>"
      "<ol>"
      "<li>Start the lab: <code>docker compose up --build -d</code> "
      "(your flags are generated automatically).</li>"
      '<li>Open the <a href="/play">challenges</a> and play from your terminal.</li>'
      "<li>Grade a flag: "
      "<code>./ctf.sh submit &lt;level-id&gt; '&lt;flag&gt;'</code>.</li>"
      "</ol>"
      "<h2>Find your way around</h2>"
      "<ul>"
      '<li><a href="/play">Challenges</a> — the four levels and their briefs.</li>'
      '<li><a href="/guide">How to run</a> — setup and prerequisites.</li>'
      '<li><a href="/map">Progression</a> — how the levels build on each other.</li>'
      '<li><a href="/portal">Portal</a> — the Secure Corp employee portal; '
      "your level-1 and level-2 targets live here.</li>"
      "</ul>"
  )
  return doc_page("Heartbleed CTF", body)


def doc_page(title, body_html):
  return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)}</title>
  <style>
    body {{ background: #f1f3f5; color: #212529; font-family: Arial, sans-serif; margin: 0; line-height: 1.55; }}
    .nav {{ background: #1864ab; padding: 0.75rem 1rem; }}
    .nav a {{ color: #fff; margin-right: 1.25rem; text-decoration: none; font-weight: bold; }}
    .nav a:hover {{ text-decoration: underline; }}
    .nav .brand {{ font-size: 1.05rem; margin-right: 1.75rem; }}
    main {{ background: white; border-radius: 8px; box-shadow: 0 3px 15px rgba(0,0,0,0.12); margin: 1.5rem auto; max-width: 820px; padding: 1.5rem 2rem 2.5rem; }}
    h1, h2, h3 {{ line-height: 1.25; }}
    h2 {{ border-bottom: 1px solid #e9ecef; padding-bottom: 0.3rem; margin-top: 2rem; }}
    a {{ color: #1864ab; }}
    code {{ background: #e9ecef; padding: 0.1rem 0.35rem; border-radius: 3px; color: #d6336c; font-size: 0.95em; }}
    pre {{ background: #0b1021; color: #e6edf3; padding: 1rem; border-radius: 6px; overflow-x: auto; }}
    pre code {{ background: none; color: inherit; padding: 0; }}
    table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
    th, td {{ border: 1px solid #dee2e6; padding: 0.5rem 0.7rem; text-align: left; }}
    th {{ background: #f1f3f5; }}
    details {{ background: #f8f9fa; border: 1px solid #e9ecef; border-radius: 6px; padding: 0.5rem 0.9rem; margin: 0.5rem 0; }}
    summary {{ cursor: pointer; font-weight: bold; }}
    ul.levels {{ list-style: none; padding: 0; }}
    ul.levels li {{ border: 1px solid #e9ecef; border-radius: 6px; margin: 0.6rem 0; padding: 0.8rem 1rem; }}
    ul.levels a {{ font-weight: bold; font-size: 1.05rem; }}
    .badge {{ display: inline-block; border-radius: 10px; font-size: 0.75rem; font-weight: bold; padding: 0.1rem 0.6rem; margin-left: 0.5rem; }}
    .badge.ready {{ background: #ebfbee; color: #2b8a3e; }}
    .badge.planned {{ background: #f1f3f5; color: #868e96; }}
    .meta {{ color: #868e96; font-size: 0.9rem; margin-top: 0.25rem; }}
  </style>
</head>
<body>
  {NAV}
  <main>{body_html}</main>
</body>
</html>
"""


def play_index():
  items = []
  for env in list_levels():
    status = env.get("LEVEL_STATUS", "planned")
    badge = "ready" if status == "ready" else "planned"
    lid = html.escape(env.get("LEVEL_ID", ""))
    title = html.escape(env.get("LEVEL_TITLE", lid))
    num = html.escape(env.get("LEVEL_NUMBER", "?"))
    pts = html.escape(env.get("LEVEL_POINTS", "0"))
    cat = html.escape(env.get("LEVEL_CATEGORY", ""))
    if status == "ready":
      head = f'<a href="/play/{lid}">Level {num} — {title}</a>'
    else:
      head = f"Level {num} — {title}"
    items.append(
        f'<li>{head}<span class="badge {badge}">{html.escape(status)}</span>'
        f'<div class="meta">{cat} · {pts} points</div></li>'
    )
  body = (
      "<h1>Challenges</h1>"
      "<p>Read a brief here, then play it from your terminal. Grade flags with "
      "<code>./ctf.sh submit &lt;level-id&gt; '&lt;flag&gt;'</code> — the portal "
      "only shows the briefs, it doesn't grade.</p>"
      f'<ul class="levels">{"".join(items)}</ul>'
  )
  return doc_page("Challenges", body)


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
      self.send_html(home_page())
    elif self.path == "/portal":
      self.send_html(login_page())
    elif self.path == "/health":
      self.send_html("ok", status=200)
    elif self.path == "/flag3.enc":
      # Level 3: the portal publishes the level-3 flag encrypted with the vault
      # passphrase (AES-256-CBC). Anyone can download this ciphertext; only the
      # (Heartbleed-leaked) passphrase decrypts it.
      try:
        with open("/share/flag3.enc", "rb") as f:
          blob = f.read()
      except OSError:
        self.send_error(404, "level-3 ciphertext not published yet")
        return
      self.send_response(200)
      self.send_header("Content-Type", "application/octet-stream")
      self.send_header("Content-Disposition", "attachment; filename=flag3.enc")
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
      self.send_header("Location", "/portal")
      self.send_header(
          "Set-Cookie", "session=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
      )
      self.end_headers()
    elif self.path in ("/play", "/play/"):
      self.send_html(play_index())
    elif self.path.startswith("/play/"):
      # Only challenge.md, resolved through the directory allowlist. An unknown
      # or malformed id simply 404s; solution.md is never reachable.
      level_id = self.path[len("/play/"):].strip("/")
      cpath = challenge_path_for(level_id)
      text = read_text(cpath) if cpath else None
      if text is None:
        self.send_error(404, "no such challenge")
        return
      self.send_html(doc_page(f"Level — {html.escape(level_id)}",
                              render_markdown(text)))
    elif self.path == "/guide":
      text = read_text(os.path.join(DOCS_DIR, "how-to-run.md"))
      if text is None:
        self.send_error(404, "guide not available")
        return
      self.send_html(doc_page("How to run", render_markdown(text)))
    elif self.path == "/map":
      text = read_text(os.path.join(LEVELS_DIR, "README.md"))
      if text is None:
        self.send_error(404, "progression not available")
        return
      self.send_html(doc_page("Progression", render_markdown(text)))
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
          f"session={session_id}; Path=/; HttpOnly",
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