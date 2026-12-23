#!/usr/bin/env python3
"""Device Guard Hub — dashboard sa PC para sa lahat ng phone na may Device Guard.

- May login (password na ikaw ang mag-set sa unang bukas).
- Idinadagdag ang phone sa pamamagitan ng IP + PIN ng app (o ng auto-scan sa Wi-Fi).
- Lahat ng kontrol sa app ay kaya ring gawin dito: volume, ringer, brightness,
  locks, call card, auto speaker, oras ng power lock.

Walang kailangang i-install bukod sa Python 3. Walang third-party package.
Patakbuhin: python DeviceGuardHub.py
"""

import argparse
import hashlib
import json
import os
import re
import secrets
import socket
import threading
import time
import urllib.error
import urllib.parse
import string
import subprocess
import sys
import traceback
import urllib.request
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_DIR = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False)
                                      else __file__))


def _data_dir():
    """Iisang data folder (%APPDATA%\\DeviceGuardHub) para sa EXE at Python mode,
    kaya pareho ang password at listahan ng phone sa dalawa."""
    override = os.environ.get("HUB_DATA_DIR")
    if override:
        try:
            os.makedirs(override, exist_ok=True)
            return override
        except Exception:
            pass
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    path = os.path.join(base, "DeviceGuardHub")
    try:
        os.makedirs(path, exist_ok=True)
        return path
    except Exception:
        return APP_DIR


DATA_DIR = _data_dir()
DATA_FILE = os.path.join(DATA_DIR, "hub_data.json")
LOG_FILE = os.path.join(DATA_DIR, "hub.log")
PHONE_PORT = 8080
RELAY_HOLD = 20.0       # ilang segundo hinihintay ng /relay/poll ang utos
RELAY_CALL_TIMEOUT = 9.0
CLOUD_MODE = bool(os.environ.get("PORT"))
SESSION_TTL = 12 * 3600
COOKIE = "dghub"
PBKDF2_ROUNDS = 200_000

LOCK = threading.Lock()


def say(text):
    """Isulat sa hub.log at sa console kung meron (walang console ang EXE)."""
    line = "%s %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), text)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except Exception:
        pass
    if sys.stdout is not None:
        try:
            print(text)
        except Exception:
            pass


def message_box(text, error=False):
    """Kapag walang console (EXE), dito lumalabas ang mensahe."""
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, text, "Device Guard Hub",
                                         0x10 if error else 0x40)
        return
    except Exception:
        pass
    say(text)


# ------------------------------------------------------------------ storage

def load_data():
    try:
        with open(DATA_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        data = {}
    if not isinstance(data, dict):
        data = {}
    data.setdefault("password", None)
    data.setdefault("phones", [])
    return data


def save_data(data):
    tmp = DATA_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, DATA_FILE)


def make_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return {"salt": salt.hex(), "hash": digest.hex(), "rounds": PBKDF2_ROUNDS}


def check_password(password, record):
    if not record:
        return False
    try:
        salt = bytes.fromhex(record["salt"])
        rounds = int(record.get("rounds", PBKDF2_ROUNDS))
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
        return secrets.compare_digest(digest.hex(), record["hash"])
    except Exception:
        return False


# ------------------------------------------------------------- phone client

def phone_host(host):
    """Idinadagdag ang :8080 kapag walang port."""
    host = (host or "").strip().rstrip("/")
    host = re.sub(r"^https?://", "", host)
    if not host:
        return ""
    return host if ":" in host else host + ":" + str(PHONE_PORT)


def http_json(url, body=None, timeout=3.0, method=None):
    data = None
    if body is not None:
        data = urllib.parse.urlencode(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method or ("POST" if data else "GET"))
    if data is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    with urllib.request.urlopen(req, timeout=timeout) as res:
        raw = res.read().decode("utf-8", "replace")
        code = res.status
    try:
        return code, json.loads(raw)
    except Exception:
        return code, {"ok": False, "error": "Hindi JSON ang sagot (HTTP %s)." % code}


# ------------------------------------------------------------- cloud relay
# Ang phone ay kumokonekta PALABAS sa hub (long-poll). Walang kailangang port
# forwarding o public IP sa phone — kaya gumagana ito sa hosted na hub.


class Relay:
    """Mga phone na naka-cloud link at ang mga naghihintay na utos para sa kanila."""

    def __init__(self):
        self.cond = threading.Condition()
        self.devices = {}    # rid -> {"id","name","model","seen","queue"}
        self.events = {}     # cmdid -> threading.Event
        self.replies = {}    # cmdid -> (status, body)

    def poll(self, rid, name, model, hold):
        deadline = time.time() + hold
        with self.cond:
            dev = self.devices.get(rid)
            if dev is None:
                dev = {"id": rid, "name": name or rid[:8], "model": model or "",
                       "seen": 0, "queue": []}
                self.devices[rid] = dev
            if name:
                dev["name"] = name
            if model:
                dev["model"] = model
            dev["seen"] = time.time()
            while not dev["queue"]:
                remaining = deadline - time.time()
                if remaining <= 0:
                    return None
                self.cond.wait(min(remaining, 5.0))
                dev["seen"] = time.time()
            return dev["queue"].pop(0)

    def reply(self, cmdid, status, body):
        with self.cond:
            self.replies[cmdid] = (int(status), body or "")
            ev = self.events.get(cmdid)
            if ev is not None:
                ev.set()

    def call(self, rid, method, path, body="", timeout=RELAY_CALL_TIMEOUT):
        cmdid = secrets.token_hex(8)
        cmd = {"rid": cmdid, "method": method, "path": path, "body": body or ""}
        with self.cond:
            dev = self.devices.get(rid)
            if dev is None or time.time() - dev["seen"] > RELAY_HOLD + 30:
                raise RuntimeError("Offline (cloud): wala ang phone sa hub. "
                                   "Naka-ON ba ang internet at ang Cloud link sa app?")
            ev = threading.Event()
            self.events[cmdid] = ev
            dev["queue"].append(cmd)
            self.cond.notify_all()
        try:
            got = ev.wait(timeout)
        finally:
            with self.cond:
                self.events.pop(cmdid, None)
                result = self.replies.pop(cmdid, None)
        if not got or result is None:
            raise RuntimeError("Hindi sumagot ang phone (cloud timeout).")
        return result

    def waiting(self):
        now = time.time()
        with self.cond:
            return [dict(d) for d in self.devices.values()
                    if now - d["seen"] < RELAY_HOLD + 30]


RELAY = Relay()


class Hub:
    """Nagtatago ng phone list at ng tokens ng bawat phone."""

    def __init__(self):
        self.data = load_data()
        self.tokens = {}          # host -> (token, expiry_ms)
        self.sessions = {}        # token -> expiry (epoch seconds)
        self.lock = threading.Lock()

    # --- password / sessions
    def has_password(self):
        return bool(self.data.get("password"))

    def set_password(self, password):
        self.data["password"] = make_password(password)
        save_data(self.data)

    def login_ok(self, password):
        return check_password(password, self.data.get("password"))

    def new_session(self):
        token = secrets.token_urlsafe(24)
        with self.lock:
            self.sessions[token] = time.time() + SESSION_TTL
        return token

    def session_ok(self, token):
        if not token:
            return False
        with self.lock:
            exp = self.sessions.get(token)
            if not exp:
                return False
            if exp < time.time():
                self.sessions.pop(token, None)
                return False
            self.sessions[token] = time.time() + SESSION_TTL
            return True

    def drop_session(self, token):
        with self.lock:
            self.sessions.pop(token or "", None)

    # --- phone list
    def phones(self):
        return list(self.data.get("phones", []))

    def find(self, phone_id):
        for phone in self.phones():
            if phone["id"] == phone_id:
                return phone
        return None

    def add_phone(self, name, host, pin):
        raw = (host or "").strip()
        cloud = False
        dev = None
        if raw.lower().startswith("cloud:"):
            # Cloud phone: "cloud:<id>" o "cloud:<simula ng id>" mula sa phone.
            rid = re.sub(r"[^a-f0-9]", "", raw[6:].strip().lower())
            if not rid:
                return None, "Kulang ang Cloud ID ng phone."
            active = RELAY.waiting()
            exact = [d for d in active if d["id"] == rid]
            if exact:
                dev = exact[0]
            else:
                matches = [d for d in active if d["id"].startswith(rid)]
                if len(matches) == 1:
                    dev = matches[0]
            if dev is None:
                return None, ("Walang phone na naka-cloud link sa ID na iyon. "
                              "Naka-ON ba ang internet at ang Cloud link sa app?")
            host = "cloud:" + dev["id"]
            cloud = True
        else:
            host = phone_host(host)
        if not host:
            return None, "Kulang ang IP o host ng phone."
        for phone in self.phones():
            if phone["host"] == host:
                return None, "Nakalista na ang phone na ito."
        label = (name or "").strip()
        if not label:
            label = (dev["name"] if dev else "") or host
        phone = {
            "id": secrets.token_hex(6),
            "name": label,
            "host": host,
            "pin": (pin or "").strip(),
        }
        if cloud:
            phone["cloud"] = True
        self.data["phones"].append(phone)
        save_data(self.data)
        return phone, None

    def remove_phone(self, phone_id):
        before = len(self.phones())
        self.data["phones"] = [p for p in self.phones() if p["id"] != phone_id]
        if len(self.data["phones"]) != before:
            save_data(self.data)
            return True
        return False

    def update_phone(self, phone_id, name, pin):
        phone = self.find(phone_id)
        if not phone:
            return None
        if name:
            phone["name"] = name.strip()
        if pin is not None:
            phone["pin"] = pin.strip()
            self.tokens.pop(phone["host"], None)
        save_data(self.data)
        return phone

    # --- talking to a phone
    def request(self, phone, method, path, query=None, body=None, timeout=3.0):
        """Tawag sa phone: direkta sa LAN IP, o sa cloud relay kapag cloud phone."""
        host = phone.get("host") or ""
        suffix = ("?" + urllib.parse.urlencode(query)) if query else ""
        if host.startswith("cloud:"):
            payload = urllib.parse.urlencode(body) if body else ""
            code, raw = RELAY.call(host[6:], method, path + suffix, payload,
                                   timeout=max(timeout, RELAY_CALL_TIMEOUT))
            try:
                return code, json.loads(raw)
            except Exception:
                return code, {"ok": False, "error": "Hindi JSON ang sagot (HTTP %s)." % code}
        return http_json("http://%s%s%s" % (host, path, suffix),
                         body if body else None, timeout=timeout, method=method)

    def token(self, phone):
        key = phone["host"]
        with self.lock:
            hit = self.tokens.get(key)
        if hit and hit[1] > time.time() * 1000:
            return hit[0]
        if not phone.get("pin"):
            return ""
        try:
            code, body = self.request(phone, "POST", "/api/login", body={"pin": phone["pin"]})
        except Exception as err:
            if key.startswith("cloud:"):
                raise RuntimeError(str(err))
            raise RuntimeError("Hindi maabot ang phone (%s). Naka-ON ba ang web panel sa phone?"
                               % getattr(err, "reason", err))
        token = body.get("token") if isinstance(body, dict) else None
        if not token:
            raise RuntimeError(body.get("error") or "Hindi tinanggap ang PIN.")
        with self.lock:
            self.tokens[key] = (token, time.time() * 1000 + 11 * 3600 * 1000)
        return token

    def state(self, phone):
        host = phone["host"]
        last = None
        for _ in range(2):
            try:
                token = self.token(phone)
            except Exception as err:
                return None, str(err)
            if not token:
                return None, "Walang PIN para sa phone na ito."
            try:
                code, body = self.request(phone, "GET", "/api/state",
                                          query={"token": token}, timeout=2.5)
            except urllib.error.HTTPError as err:
                last = "HTTP %s" % err.code
                with self.lock:
                    self.tokens.pop(host, None)
                continue
            except urllib.error.URLError as err:
                if host.startswith("cloud:"):
                    return None, str(err)
                return None, "Hindi maabot (%s). Naka-ON ba ang web panel sa phone?" % (
                    getattr(err, "reason", err))
            except Exception as err:
                if host.startswith("cloud:"):
                    return None, str(err)
                return None, "Hindi maabot (%s)." % err
            if code == 401:
                with self.lock:
                    self.tokens.pop(host, None)
                last = "Kailangan ng PIN."
                continue
            if isinstance(body, dict) and body.get("ok"):
                return body.get("state") or {}, None
            last = body.get("error") if isinstance(body, dict) else None
        return None, last or "Hindi makuha ang state."

    def set_value(self, phone, key, value):
        """(error, state) — ibinabalik din ang bagong state ng phone para hindi na
        kailangang mag-query muli ng /api/state pagkatapos ng bawat pagbabago."""
        host = phone["host"]
        last = None
        for _ in range(2):
            try:
                token = self.token(phone)
            except Exception as err:
                return str(err), None
            if not token:
                return "Walang PIN para sa phone na ito.", None
            try:
                code, body = self.request(phone, "POST", "/api/set",
                                          query={"token": token},
                                          body={"k": key, "v": str(value)}, timeout=4.0)
            except urllib.error.HTTPError as err:
                last = "HTTP %s" % err.code
                with self.lock:
                    self.tokens.pop(host, None)
                continue
            except Exception as err:
                if host.startswith("cloud:"):
                    return str(err), None
                return "Hindi maabot (%s)." % err, None
            if code == 401:
                with self.lock:
                    self.tokens.pop(host, None)
                last = "Kailangan ng PIN."
                continue
            if isinstance(body, dict) and body.get("ok"):
                return None, (body.get("state") or None)
            last = body.get("error") if isinstance(body, dict) else None
        return last or "Hindi na-set.", None


HUB = Hub()


def is_cloud_phone(phone):
    return bool(phone.get("cloud")) or (phone.get("host") or "").startswith("cloud:")


def relay_scan():
    """Mga phone na naka-cloud link sa hub na ito."""
    found = []
    added = {p.get("host") for p in HUB.phones()}
    for dev in RELAY.waiting():
        host = "cloud:" + dev["id"]
        found.append({"host": host, "name": dev.get("name") or dev["id"][:8],
                      "model": dev.get("model") or "", "cloud": True,
                      "added": host in added})
    return found


def local_address():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
        finally:
            sock.close()
    except Exception:
        return ""


def probe(host, timeout=0.45):
    try:
        code, body = http_json("http://%s/api/fleet/info" % host, timeout=timeout)
        if code == 200 and isinstance(body, dict) and body.get("app") == "deviceguard":
            return {"host": host, "name": body.get("name") or host,
                    "port": body.get("port") or PHONE_PORT}
    except Exception:
        return None
    return None


def scan_network():
    base = local_address()
    if not base:
        return [], "Walang network. Ikonekta muna ang PC sa parehong Wi-Fi."
    prefix = base.rsplit(".", 1)[0] + "."
    hosts = [prefix + str(i) for i in range(1, 255)]
    known = {p["host"].split(":")[0] for p in HUB.phones()}
    found = []
    with ThreadPoolExecutor(max_workers=96) as pool:
        for hit in pool.map(lambda h: probe(h + ":" + str(PHONE_PORT)), hosts):
            if hit:
                found.append(hit)
    for ip in known:
        if not any(f["host"].split(":")[0] == ip for f in found):
            hit = probe(ip + ":" + str(PHONE_PORT), timeout=0.8)
            if hit:
                found.append(hit)
    added = {p["host"].split(":")[0] for p in HUB.phones()}
    for hit in found:
        hit["added"] = hit["host"].split(":")[0] in added
    return found, None


# --------------------------------------------------------------------- HTML

LOGIN_HTML = string.Template("""<!doctype html><html lang="fil"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Device Guard Hub</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;
justify-content:center;background:#0a1211;color:#e8f2f0;font:15px/1.5 system-ui,Segoe UI,sans-serif}
.card{width:340px;max-width:92vw;background:#111d1b;border:1px solid #1f3330;border-radius:18px;
padding:26px;box-shadow:0 18px 50px rgba(0,0,0,.5)}
h1{font-size:19px;margin:0 0 4px}p.sub{margin:0 0 18px;color:#8ba39f;font-size:13px}
input{width:100%;padding:12px 14px;border-radius:12px;border:1px solid #24403b;background:#0d1817;
color:#e8f2f0;font-size:15px;margin-bottom:12px}
button{width:100%;padding:12px;border:0;border-radius:12px;background:#17b978;color:#04140e;
font-weight:700;font-size:15px;cursor:pointer}button:hover{filter:brightness(1.08)}
.err{color:#ff8a8a;font-size:13px;margin-bottom:10px;min-height:18px}
.hint{color:#8ba39f;font-size:12px;line-height:1.45;margin:12px 0 0}
.hint code{color:#c8dcd8;font-size:11.5px}
</style></head><body><form class="card" id="f">
<h1>Device Guard Hub</h1><p class="sub">${sub}</p>
<div class="err" id="e"></div>
<input type="password" id="p" placeholder="Password" autofocus autocomplete="current-password">
${extra}
<button type="submit">${action}</button>
${note}</form><script>
document.getElementById('f').onsubmit=async function(ev){ev.preventDefault();
var p=document.getElementById('p').value, e=document.getElementById('e');
var body={password:p};
${js_extra}
var r=await fetch('${url}',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify(body)});var d=await r.json().catch(function(){return {}});
if(d.ok){location.href='/';}else{e.textContent=d.error||'May mali.';}};
</script></body></html>""")

DASH_HTML = """<!doctype html><html lang="fil"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Device Guard</title><style>
:root{--bg:#070c0b;--panel:#0a1211;--card:#111a18;--line:#1b2724;--txt:#eaf3f1;--dim:#83938f;
--ok:#2ee27f;--oktx:#04140e;--bad:#ff6b6b;--track:#243430}
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;height:100vh;overflow:hidden;display:flex;flex-direction:column;
background:var(--bg);color:var(--txt);font:14px/1.45 system-ui,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased}
input,select,button{font-family:inherit;outline:none}

/* ---------- top bar ---------- */
header.topbar{flex:0 0 auto;z-index:9;display:flex;gap:8px;align-items:center;flex-wrap:wrap;
padding:9px 16px;background:#070c0bf2;border-bottom:1px solid var(--line);backdrop-filter:blur(10px)}
header .brand{min-width:0}
header h1{margin:0;font-size:16px;letter-spacing:.2px}
header .brand p{margin:0;font-size:11px;color:var(--dim)}
header .grow{flex:1}
button{background:#16211f;border:1px solid #223230;color:var(--txt);border-radius:11px;
padding:8px 12px;font-size:12.5px;cursor:pointer;transition:background .12s,border-color .12s,transform .06s}
button:hover{background:#1b2825;border-color:#2e4a44}
button:active{transform:translateY(1px)}
button.primary{background:var(--ok);border-color:var(--ok);color:var(--oktx);font-weight:700}
button.danger{background:#241614;border-color:#3f2523;color:#ffb0aa}
button.ghost{background:transparent;border-color:transparent;color:var(--dim)}
button.ghost:hover{background:#16211f;color:var(--txt)}

/* ---------- shell ---------- */
.shell{flex:1;min-height:0;display:grid;grid-template-columns:282px minmax(0,1fr);grid-template-rows:minmax(0,1fr)}
aside{min-height:0;overflow:hidden;
border-right:1px solid var(--line);background:var(--panel);padding:12px;display:flex;flex-direction:column;gap:8px}
aside .top{display:flex;align-items:center;gap:8px;margin:2px 2px 2px}
aside .top h2{margin:0;font-size:10.5px;letter-spacing:.13em;text-transform:uppercase;color:var(--ok);flex:1;font-weight:700}
aside .top span{font-size:11px;color:var(--dim)}
#list{display:flex;flex-direction:column;gap:6px;overflow:auto;flex:1;min-height:0}
.item{display:flex;gap:10px;align-items:center;width:100%;text-align:left;background:#0f1917;
border:1px solid var(--line);border-radius:13px;padding:9px 10px;color:var(--txt);cursor:pointer}
.item:hover{background:#14211e}
.item.sel{border-color:#2c6b56;background:#122a23;box-shadow:inset 3px 0 0 var(--ok)}
.item .it{min-width:0;flex:1}
.item b{display:block;font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.item i{display:block;font-style:normal;font-size:11px;color:var(--dim);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.dot{width:9px;height:9px;border-radius:50%;background:var(--bad);flex:0 0 auto;box-shadow:0 0 0 3px #ff6b6b22}
.dot.ok{background:var(--ok);box-shadow:0 0 0 3px #2ee27f22}
aside .note{font-size:11px;color:var(--dim);padding:2px}

.detail{padding:18px 18px 40px;min-width:0;height:100%;overflow-y:auto;overscroll-behavior:contain}
.phone{max-width:700px;margin:0 auto}
footer{max-width:700px;margin:14px auto 0;color:var(--dim);font-size:11px}

/* ---------- phone header (same as app) ---------- */
.ptop{display:flex;align-items:flex-start;gap:12px;margin:2px 0 4px}
.ptop .names{min-width:0;flex:1}
.pname{display:flex;align-items:center;gap:8px;font-size:25px;font-weight:800;letter-spacing:-.4px;line-height:1.15}
.pname span.t{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.pname span.t:hover{text-decoration:underline dotted #3b5a52;cursor:pointer}
.psub{font-size:11.5px;color:var(--dim);margin-top:2px}
.psub.bad{color:#ff9b96}
.gpill{border:0;border-radius:99px;padding:8px 14px;font-size:11.5px;font-weight:800;letter-spacing:.06em;
text-transform:uppercase;background:#1c2a27;color:#96a8a4;flex:0 0 auto;margin-top:4px;cursor:pointer}
.gpill.on{background:var(--ok);color:var(--oktx)}
.bchip{border-radius:99px;padding:8px 12px;font-size:11.5px;font-weight:800;letter-spacing:.06em;
background:#1c2a27;color:#96a8a4;flex:0 0 auto;margin-top:4px}
.bchip.low{background:#3a1f1d;color:#ff9b96}

/* ---------- sections ---------- */
h3.sec{margin:20px 0 7px;font-size:10.5px;letter-spacing:.14em;text-transform:uppercase;
color:var(--ok);font-weight:800}
.card{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:4px 14px 6px}
.rw{display:flex;align-items:center;gap:12px;padding:10px 0;border-bottom:1px solid #17211f}
.rw:last-child{border-bottom:0}
.rw .tx{flex:1;min-width:0}
.rw b{display:block;font-size:13.5px;font-weight:700;line-height:1.3}
.rw i{display:block;font-style:normal;font-size:11.5px;color:var(--dim);line-height:1.4;margin-top:1px}
.warn{margin:-2px 0 10px;font-size:12px;line-height:1.5;color:#f0a14a}
.acc{padding:2px 0 6px;font-size:12px;line-height:1.95;color:#c6d6d2}
.acc .yes{color:#cfeee0}.acc .yes b{color:var(--ok);font-weight:700}
.acc .no{color:#ffb0aa}.acc .no b{color:var(--bad);font-weight:700}
.btns{display:grid;grid-template-columns:1fr 1fr;gap:8px;padding:10px 0}
.btns button{width:100%;border:0;background:#16211f;border-radius:12px;padding:11px 8px;font-size:12.5px;font-weight:700}
.btns button:hover{background:#1c2a27}

/* switch */
.sw{position:relative;width:46px;height:25px;border-radius:99px;background:#22302d;border:0;padding:0;
flex:0 0 auto;cursor:pointer;transition:background .16s}
.sw span{position:absolute;top:3px;left:3px;width:19px;height:19px;border-radius:50%;background:#5b6f6b;transition:left .16s,background .16s}
.sw.on{background:var(--ok)}
.sw.on span{left:24px;background:#04140e}
.sw.busy{opacity:.6}

/* volume */
.vr{padding:9px 0;border-bottom:1px solid #17211f}
.vr:last-of-type{border-bottom:0}
.vtop{display:flex;align-items:baseline;justify-content:space-between;gap:10px;margin-bottom:3px}
.vtop b{font-size:13px;font-weight:600}
.vtop .val{font-size:12px;font-weight:800;color:var(--ok);font-variant-numeric:tabular-nums}
input[type=range]{-webkit-appearance:none;appearance:none;width:100%;height:18px;background:transparent;cursor:pointer;margin:0;display:block}
input[type=range]::-webkit-slider-runnable-track{height:3px;border-radius:99px;
background:linear-gradient(90deg,var(--ok) var(--p,0%),var(--track) var(--p,0%))}
input[type=range]::-webkit-slider-thumb{-webkit-appearance:none;width:13px;height:13px;border-radius:50%;
background:var(--ok);border:0;margin-top:-5px;box-shadow:0 0 0 3px #2ee27f1f}
input[type=range]::-moz-range-track{height:3px;border-radius:99px;background:var(--track)}
input[type=range]::-moz-range-progress{height:3px;border-radius:99px;background:var(--ok)}
input[type=range]::-moz-range-thumb{width:13px;height:13px;border:0;border-radius:50%;background:var(--ok)}

/* segmented */
.seg{display:flex;gap:8px;padding:10px 0}
.seg button{flex:1;border:0;background:#16211f;border-radius:12px;padding:11px 8px;font-size:12.5px;font-weight:700;color:#c6d6d2}
.seg button:hover{background:#1c2a27}
.seg button.on{background:var(--ok);color:var(--oktx)}

/* display */
.wide{width:100%;border:0;background:#16211f;border-radius:12px;padding:11px 10px;font-size:12.5px;
font-weight:700;text-align:center;color:var(--txt);cursor:pointer}
select.wide{appearance:none;text-align:center;text-align-last:center;border:0}
.selwrap{padding:10px 0}

/* power lock days */
.plhint{font-size:11.5px;color:var(--dim);line-height:1.5;padding:6px 0 8px}
.dayrow{display:grid;grid-template-columns:82px 1fr 1fr;gap:8px;align-items:center;margin-bottom:8px}
.pill{border:0;border-radius:11px;background:#16211f;color:#c6d6d2;font-size:12.5px;font-weight:700;
padding:11px 6px;cursor:pointer;text-align:center}
.pill.on{background:var(--ok);color:var(--oktx)}
.dayrow input[type=time]{width:100%;border:0;border-radius:11px;background:#16211f;color:var(--txt);
font-size:12.5px;font-weight:700;padding:10px 4px;text-align:center;font-variant-numeric:tabular-nums}
.dayrow input[type=time]::-webkit-calendar-picker-indicator{filter:invert(.7);opacity:.6}
.clearall{width:100%;border:0;background:#16211f;border-radius:12px;padding:12px;font-size:12.5px;
font-weight:700;margin:2px 0 10px;cursor:pointer}
.clearall:hover{background:#1c2a27}
.hint{font-size:11.5px;color:var(--dim);line-height:1.5;padding:2px 0 8px}
.msg{font-size:12px;color:#ffb0aa;padding:2px 0 6px}
.box{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:34px 22px;color:var(--dim);text-align:center}

/* dialogs */
dialog{border:1px solid var(--line);border-radius:18px;background:var(--card);color:var(--txt);
padding:18px;width:min(440px,92vw)}dialog::backdrop{background:#000b}
dialog h2{margin:0 0 12px;font-size:17px}
dialog input{width:100%;margin-bottom:9px;background:#0d1715;border:1px solid #223230;color:var(--txt);
border-radius:11px;padding:11px;font-size:13px}
dialog input:focus{border-color:#2c6b56}
.scanlist{max-height:240px;overflow:auto;margin:8px 0;border:1px solid var(--line);border-radius:12px}
.scanlist div{display:flex;justify-content:space-between;gap:10px;align-items:center;padding:8px 10px;
border-bottom:1px solid var(--line);font-size:13px}
.scanlist div:last-child{border-bottom:0}
@media(max-width:860px){
 body{display:block;height:auto;overflow:auto}
 .shell{display:block;flex:none}
 aside{height:auto;overflow:visible;border-right:0;border-bottom:1px solid var(--line)}
 #list{flex:0 0 auto;flex-direction:row;overflow-x:auto;padding-bottom:4px}
 .item{min-width:200px}
 .detail{height:auto;overflow:visible;padding:14px 12px 34px}
 .pname{font-size:21px}
}
</style></head><body>
<header class="topbar">
  <div class="brand"><h1>Device Guard</h1><p>Controller ng phone settings</p></div>
  <span class="grow"></span>
  <button onclick="openAdd()">+ Phone</button>
  <button onclick="scan()">I-scan</button>
  <button onclick="refresh(true)">I-refresh</button>
  <button id="quitBtn" class="ghost" onclick="quitHub()">Isara ang hub</button>
  <button class="danger" onclick="logout()">Logout</button>
</header>
<div class="shell">
  <aside>
    <div class="top"><h2>Mga phone</h2><span id="count"></span></div>
    <div id="list"></div>
    <div class="note">Pindutin ang pangalan ng phone para palitan ito.</div>
  </aside>
  <section class="detail">
    <div class="phone" id="detail"></div>
    <footer id="foot"></footer>
  </section>
</div>

<dialog id="addDlg"><h2>Magdagdag ng phone</h2>
  <input id="aName" placeholder="Pangalan (hal. Ate - SM-A065F)">
  <input id="aHost" placeholder="IP ng phone (hal. 192.168.1.37)">
  <input id="aPin" placeholder="PIN ng app sa phone" type="password">
  <div class="msg" id="aMsg"></div>
  <div style="display:flex;gap:8px;justify-content:flex-end">
    <button onclick="document.getElementById('addDlg').close()">Isara</button>
    <button class="primary" onclick="addPhone()">Idagdag</button>
  </div>
</dialog>

<dialog id="scanDlg"><h2>Nahanap sa Wi-Fi</h2>
  <div class="scanlist" id="scanList"></div>
  <div class="msg" id="sMsg"></div>
  <div style="display:flex;gap:8px;justify-content:flex-end">
    <button onclick="document.getElementById('scanDlg').close()">Isara</button>
  </div>
</dialog>

<script>
var PHONES = [], SEL = null, SIG = '', R = null, CLOUD = false;
var DAYS = ['Lun', 'Mar', 'Miy', 'Hue', 'Bie', 'Sab', 'Lin'];

function el(t, c, txt) {
  var e = document.createElement(t);
  if (c) e.className = c;
  if (txt != null) e.textContent = txt;
  return e;
}
function hostName(p) { return p.cloud ? 'Cloud' : p.host; }
function sel() {
  for (var i = 0; i < PHONES.length; i++) if (PHONES[i].id === SEL) return PHONES[i];
  return null;
}
function dtMap(v) {
  var m = {};
  if (!v) return m;
  var a = String(v).split(';');
  for (var i = 0; i < a.length; i++) {
    var eq = a[i].indexOf('=');
    if (eq > 0) m[a[i].substring(0, eq)] = a[i].substring(eq + 1);
  }
  return m;
}
function dtv(st, day, which) {
  var r = dtMap(st.pldt)[String(day)];
  if (r) { var p = r.split('-'); return p[which] || ''; }
  return which === 0 ? (st.plstart || '') : (st.plend || '');
}
function volPair(cur) {
  if (cur instanceof Array) return [Number(cur[0]) || 0, Number(cur[1]) || 15];
  if (typeof cur === 'number') return [cur, 15];
  return [0, 15];
}
function pctOf(cur, max) {
  var m = Number(max) || 15;
  return Math.round((Number(cur) || 0) * 100 / m) + '%';
}
async function api(path, body) {
  var opt = body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : {};
  var r = await fetch(path, opt);
  if (r.status === 401) { location.href = '/login'; throw new Error('login'); }
  return r.json();
}
function paint(rng) {
  var max = Number(rng.max) || 0, min = Number(rng.min) || 0, v = Number(rng.value) || 0;
  var pct = max > min ? Math.round((v - min) * 100 / (max - min)) : 0;
  rng.style.setProperty('--p', pct + '%');
}
function stale(node, ms) {
  var t = Number((node && node.dataset && node.dataset.sent) || 0);
  return t && (Date.now() - t) < ms;
}
function busyWith(node) {
  return document.activeElement === node || stale(node, 2500);
}

async function refresh(force) {
  if (!force && document.querySelector('dialog[open]')) return;
  var d;
  try { d = await api('/api/state'); } catch (e) { return; }
  PHONES = (d && d.phones) || [];
  CLOUD = !!(d && d.cloud);
  var qb = document.getElementById('quitBtn');
  if (qb) qb.style.display = CLOUD ? 'none' : '';
  if (!SEL || !sel()) SEL = PHONES.length ? PHONES[0].id : null;
  var sig = PHONES.map(function (p) { return p.id + (p.online ? '1' : '0') + p.name; }).join('|') + '#' + SEL;
  if (sig !== SIG) { SIG = sig; build(); } else { sync(); }
  document.getElementById('foot').textContent = 'Huling refresh: ' + ((d && d.time) || '') +
    (d && d.count ? ('  ·  ' + d.count + ' phone') : '');
}
async function logout() { await fetch('/api/logout', { method: 'POST' }); location.href = '/login'; }
async function quitHub() {
  if (!confirm('Isara ang Device Guard Hub? Kailangan mong buksan muli ang EXE para gumamit.')) return;
  await fetch('/api/quit', { method: 'POST' });
  document.body.innerHTML = '<div style="padding:40px;font:16px system-ui,sans-serif;color:#eaf3f1">' +
    'Nakatigil na ang Device Guard Hub. Isara na ang tab na ito.</div>';
}
function takeState(id, state) {
  for (var i = 0; i < PHONES.length; i++) {
    if (PHONES[i].id === id) {
      PHONES[i].state = state || {};
      PHONES[i].online = true;
      PHONES[i].error = null;
      return;
    }
  }
}
async function send(id, k, v, node) {
  if (node) node.dataset.sent = String(Date.now());
  var d;
  try {
    d = await api('/api/set', { id: id, k: k, v: String(v) });
  } catch (e) {
    if (node) delete node.dataset.sent;
    return;
  }
  var states = (d && d.states) || {};
  for (var key in states) {
    if (states.hasOwnProperty(key)) takeState(key, states[key]);
  }
  if (node) delete node.dataset.sent;
  if (d && d.error) { alert(d.error); refresh(true); return; }
  // Direkta nang gamitin ang state na galing sa phone — walang dagdag na ikot.
  if (states[id]) sync(); else refresh(true);
}
/* Habang hinihila ang slider, ipinapadala agad (throttled) para sumunod ang phone. */
function pushLive(id, key, node) {
  var now = Date.now(), val = String(node.value);
  if (val === node._val && !node._busy) return;
  if (node._busy) { node._next = true; return; }
  if (now - (node._last || 0) < 120) {
    clearTimeout(node._to);
    node._to = setTimeout(function () { node._last = 0; pushLive(id, key, node); }, 110);
    return;
  }
  node._last = now;
  node._val = val;
  node._busy = true;
  send(id, key, node.value, node).then(function () {
    node._busy = false;
    if (node._next) { node._next = false; node._last = 0; pushLive(id, key, node); }
  });
}
function flushLive(id, key, node) {
  clearTimeout(node._to);
  node._last = 0;
  pushLive(id, key, node);
}

/* ---------------------------------------------------------------- parts */
function card() { return el('div', 'card'); }
function sec(t) { return el('h3', 'sec', t); }
function sw(on) {
  var b = el('button', 'sw' + (on ? ' on' : ''));
  b.type = 'button';
  b.appendChild(el('span'));
  return b;
}
function tRow(p, key, title, desc, on) {
  var r = el('div', 'rw');
  var tx = el('div', 'tx');
  tx.appendChild(el('b', null, title));
  if (desc) tx.appendChild(el('i', null, desc));
  r.appendChild(tx);
  var s = sw(!!on);
  s.onclick = function () {
    var nx = s.className.indexOf('on') < 0;
    s.className = 'sw' + (nx ? ' on' : '') + ' busy';
    s.dataset.sent = String(Date.now());
    send(p.id, key, nx ? 1 : 0, s);
  };
  r.appendChild(s);
  R.tog[key] = s;
  return r;
}
function volRow(id, key, label, cur) {
  var pair = volPair(cur);
  var row = el('div', 'vr');
  var top = el('div', 'vtop');
  top.appendChild(el('b', null, label));
  var val = el('span', 'val', pctOf(pair[0], pair[1]));
  top.appendChild(val);
  row.appendChild(top);
  var rng = el('input');
  rng.type = 'range'; rng.min = 0; rng.max = pair[1]; rng.step = 1; rng.value = pair[0];
  rng.oninput = function () {
    paint(rng); val.textContent = pctOf(rng.value, rng.max);
    pushLive(id, key, rng);
  };
  rng.onchange = function () {
    val.textContent = pctOf(rng.value, rng.max);
    flushLive(id, key, rng);
  };
  paint(rng);
  row.appendChild(rng);
  R.vol[key] = { rng: rng, val: val };
  return row;
}
function rename(p) {
  var v = prompt('Pangalan ng phone na ito (hal. Ate, Kuya, Opisina):', p.name);
  if (v === null) return;
  v = v.trim();
  if (!v) { alert('Kailangan ng pangalan.'); return; }
  api('/api/phone/update', { id: p.id, name: v }).then(function (d) {
    if (d.error) alert(d.error);
    SIG = ''; refresh(true);
  });
}

/* ---------------------------------------------------------------- build */
function build() {
  var list = document.getElementById('list');
  list.innerHTML = '';
  if (!PHONES.length) list.appendChild(el('div', 'note', 'Wala pang phone.'));
  PHONES.forEach(function (p) {
    var b = el('button', 'item' + (p.id === SEL ? ' sel' : ''));
    b.appendChild(el('span', 'dot' + (p.online ? ' ok' : '')));
    var it = el('span', 'it');
    it.appendChild(el('b', null, p.name));
    it.appendChild(el('i', null, hostName(p) + (p.online ? '' : ' · offline')));
    b.appendChild(it);
    b.onclick = function () { SEL = p.id; SIG = ''; build(); };
    list.appendChild(b);
  });
  document.getElementById('count').textContent = PHONES.length
    ? (PHONES.length + (PHONES.length === 1 ? ' phone' : ' phones')) : '';

  var d = document.getElementById('detail');
  d.innerHTML = '';
  R = { vol: {}, tog: {}, days: {}, pld: {}, guard: null, bat: null };
  var p = sel();
  if (!p) {
    d.appendChild(el('div', 'box', 'Wala pang phone sa hub. Pindutin ang “+ Phone” o “I-scan”.'));
    return;
  }
  var st = p.state || {};

  /* ---- header */
  var head = el('div', 'ptop');
  var names = el('div', 'names');
  var nm = el('div', 'pname');
  nm.appendChild(el('span', 'dot' + (p.online ? ' ok' : '')));
  var tt = el('span', 't', p.name);
  tt.title = 'Pindutin para palitan ang pangalan';
  tt.onclick = function () { rename(p); };
  nm.appendChild(tt);
  names.appendChild(nm);
  var sub = el('div', 'psub');
  sub.textContent = p.online
    ? ((st.device || 'Android') + ' · Android ' + (st.android || '?') + ' · ' + hostName(p))
    : ('Offline · ' + hostName(p) + ' · ' + (p.error || 'hindi maabot'));
  if (!p.online) sub.className = 'psub bad';
  names.appendChild(sub);
  head.appendChild(names);
  if (p.online) {
    var bp = batteryOf(st);
    var bat = el('span', 'bchip' + (bp >= 0 && bp <= 15 ? ' low' : ''), bp < 0 ? '—' : (bp + '%'));
    bat.title = 'Battery ng phone (monitoring lang)';
    bat.style.display = bp < 0 ? 'none' : '';
    R.bat = bat;
    head.appendChild(bat);
  }
  var gp = el('button', 'gpill' + (st.guard ? ' on' : ''), st.guard ? 'Guard on' : 'Guard off');
  gp.onclick = function () {
    var nx = gp.className.indexOf('on') < 0;
    gp.className = 'gpill' + (nx ? ' on' : '');
    gp.textContent = nx ? 'Guard on' : 'Guard off';
    gp.dataset.sent = String(Date.now());
    send(p.id, 'guard', nx ? 1 : 0);
  };
  R.guard = gp;
  head.appendChild(gp);
  d.appendChild(head);

  if (!p.online) {
    var offs = card();
    var orow = el('div', 'rw');
    var otx = el('div', 'tx');
    otx.appendChild(el('b', null, 'Offline ang phone'));
    otx.appendChild(el('i', null, p.error || ('Hindi maabot ang ' + hostName(p) + '. Naka-ON ba ang internet at ang app sa phone?')));
    orow.appendChild(otx);
    offs.appendChild(orow);
    d.appendChild(offs);
  }

  if (p.online) {
    /* ---- controller mode */
    d.appendChild(sec('Controller mode'));
    var c1 = card();
    c1.appendChild(tRow(p, 'guard', 'Guard mode',
      'Master switch ng lahat ng lock sa ibaba. Kapag OFF, hindi gagana ang mga switch kahit naka-ON.'
      + ' I-lock din ang volume, silent mode at brightness ng phone.', st.guard));
    if (st.guard) c1.appendChild(el('div', 'warn',
      'Aktibo: ibinabalik ng app ang settings sa loob ng ~1.5 segundo kapag ginalaw ng user.'));
    else c1.appendChild(el('div', 'warn',
      'Guard mode OFF: hindi gumagana sa phone ang mga lock sa ibaba, kahit naka-ON ang mga switch.'));

    var acc = el('div', 'acc');
    [['Brightness at display access', st.canSettings],
     ['Silent mode (Do Not Disturb)', st.canDnd],
     ['Device Owner (mahigpit na lock)', st.owner],
     ['Device admin (screen lock)', st.admin],
     ['Accessibility (takip sa Settings)', st.ansReady],
     ['PIN ng app', st.pinSet]
    ].forEach(function (a) {
      acc.appendChild(el('div', a[1] ? 'yes' : 'no', (a[1] ? '✓ ' : '✗ ') + a[0]));
    });
    c1.appendChild(acc);
    if (!st.admin || !st.canSettings) {
      c1.appendChild(el('div', 'hint', 'Buksan ang app sa phone para ibigay ang mga access na kulang.'));
    }

    var bt = el('div', 'btns');
    if (!p.cloud) {
      var bPanel = el('button', null, 'Panel ng phone');
      bPanel.title = 'Buksan sa browser ang web panel ng phone';
      bPanel.onclick = function () { window.open('http://' + p.host + '/', '_blank'); };
      bt.appendChild(bPanel);
    }
    var bPin = el('button', null, 'Palitan ang PIN');
    bPin.onclick = function () {
      var pin = prompt('Bagong PIN para sa ' + p.name + ':');
      if (pin === null) return;
      api('/api/phone/update', { id: p.id, pin: pin }).then(function (r) {
        if (r.error) alert(r.error); refresh(true);
      });
    };
    bt.appendChild(bPin);
    var bLock = el('button', null, 'I-lock ang screen');
    bLock.onclick = function () { send(p.id, 'lock', 1); };
    bt.appendChild(bLock);
    var bName = el('button', null, 'Palitan ang pangalan');
    bName.onclick = function () { rename(p); };
    bt.appendChild(bName);
    c1.appendChild(bt);
    d.appendChild(c1);

    /* ---- volume */
    d.appendChild(sec('Volume'));
    var c2 = card();
    var v = st.vol || {};
    c2.appendChild(volRow(p.id, 'media', 'Media', v.media));
    c2.appendChild(volRow(p.id, 'ring', 'Ringtone', v.ring));
    c2.appendChild(volRow(p.id, 'notif', 'Notification', v.notif));
    c2.appendChild(volRow(p.id, 'call', 'Call (voice)', v.call));
    c2.appendChild(volRow(p.id, 'alarm', 'Alarm', v.alarm));
    d.appendChild(c2);

    /* ---- sound mode */
    d.appendChild(sec('Sound mode'));
    var c3 = card();
    var seg = el('div', 'seg');
    [[2, 'Tunog'], [1, 'Vibrate'], [0, 'Silent']].forEach(function (m) {
      var b = el('button', st.ringer === m[0] ? 'on' : '', m[1]);
      b.dataset.v = String(m[0]);
      b.onclick = function () {
        var kids = seg.getElementsByTagName('button');
        for (var i = 0; i < kids.length; i++) kids[i].className = '';
        b.className = 'on';
        seg.dataset.sent = String(Date.now());
        send(p.id, 'ringer', m[0]);
      };
      seg.appendChild(b);
    });
    c3.appendChild(seg);
    d.appendChild(c3);

    /* ---- display */
    d.appendChild(sec('Display'));
    var c4 = card();
    var brRow = el('div', 'vr');
    var brt = el('div', 'vtop');
    brt.appendChild(el('b', null, 'Brightness'));
    var bv = el('span', 'val', (st.brightness || 50) + '%');
    brt.appendChild(bv);
    brRow.appendChild(brt);
    var br = el('input');
    br.type = 'range'; br.min = 1; br.max = 100; br.step = 1; br.value = st.brightness || 50;
    br.oninput = function () { paint(br); bv.textContent = br.value + '%'; pushLive(p.id, 'brightness', br); };
    br.onchange = function () {
      bv.textContent = br.value + '%';
      flushLive(p.id, 'brightness', br);
    };
    paint(br);
    brRow.appendChild(br);
    c4.appendChild(brRow);
    R.bright = { rng: br, val: bv };

    c4.appendChild(tRow(p, 'auto', 'Auto brightness', 'Sinusunod ang liwanag ng paligid.', st.auto));

    var toWrap = el('div', 'selwrap');
    var tsel = el('select', 'wide');
    [15, 30, 60, 120, 300, 600, 1800].forEach(function (s) {
      var o = el('option', null, 'Screen timeout: ' + (s < 60 ? s + ' seg' : (s / 60) + ' min'));
      o.value = s;
      if (s === st.timeout) o.selected = true;
      tsel.appendChild(o);
    });
    if (!st.timeout) tsel.value = '30';
    tsel.onchange = function () { tsel.dataset.sent = String(Date.now()); send(p.id, 'timeout', tsel.value); };
    toWrap.appendChild(tsel);
    c4.appendChild(toWrap);
    R.timeout = tsel;

    c4.appendChild(tRow(p, 'rotation', 'I-lock ang rotation', 'Naka-portrait lang ang screen.', st.rotation));
    d.appendChild(c4);

    /* ---- other controls */
    d.appendChild(sec('Iba pang control'));
    var c5 = card();
    c5.appendChild(tRow(p, 'airplane', 'Airplane mode', 'Off ang lahat ng radio: calls, data, Wi-Fi.', st.airplane));
    c5.appendChild(tRow(p, 'sets', 'I-lock ang Settings', 'Hindi mabubuksan ng user ang Settings app.', st.sets));
    c5.appendChild(tRow(p, 'shlock', 'I-lock ang quick panel', 'Hindi mabubuksan ang pull-down.', st.shlock));
    c5.appendChild(tRow(p, 'wlock', 'I-lock ang Wi-Fi', 'Mananatiling ON ang Wi-Fi.', st.wlock));
    c5.appendChild(tRow(p, 'lockair', 'I-lock ang Airplane', 'Airplane ON at hindi ma-off.', st.lockair));
    c5.appendChild(tRow(p, 'agate', 'Answer / Decline lang',
      'Habang tumatawag: SAGUTIN / TANGIHAN lang, sagot din sa volume key.', st.agate));
    c5.appendChild(tRow(p, 'vans', 'SAGUTIN/TANGIHAN card sa tawag',
      'Lumalabas ang card sa tawag; hindi napapatapik ang ring.', st.vans));
    c5.appendChild(tRow(p, 'spk', 'Auto loud speaker sa tawag',
      'Loud speaker agad pagkasagot; pwedeng i-off sa card.', st.spk));
    c5.appendChild(tRow(p, 'powlock', 'I-lock ang power button',
      'Master switch. Kapag OFF, normal ang Power off at hindi gumagana ang oras.', st.powlock));
    c5.appendChild(tRow(p, 'locate', 'Patunugin', 'Tumunog ang phone para hanapin ito.', st.locate));
    d.appendChild(c5);

    /* ---- per-day power lock */
    d.appendChild(sec('Oras ng power lock'));
    var c6 = card();
    c6.appendChild(el('div', 'plhint',
      'Pindutin ang pangalan ng araw para i-ON/OFF ito. Pindutin ang oras para baguhin.'));
    var daysOn = ',' + (st.pldays || '') + ',';
    DAYS.forEach(function (name, i) {
      var dnum = i + 1;
      var on = daysOn.indexOf(',' + dnum + ',') >= 0;
      R.days[dnum] = on;
      var row = el('div', 'dayrow');
      var pill = el('button', 'pill' + (on ? ' on' : ''), name);
      pill.type = 'button';
      pill.onclick = function () {
        R.days[dnum] = !R.days[dnum];
        pill.className = 'pill' + (R.days[dnum] ? ' on' : '');
        var keep = [];
        for (var k = 1; k <= 7; k++) if (R.days[k]) keep.push(k);
        pill.dataset.sent = String(Date.now());
        send(p.id, 'pldays', keep.join(','));
      };
      var a = el('input'); a.type = 'time'; a.value = dtv(st, dnum, 0);
      var b = el('input'); b.type = 'time'; b.value = dtv(st, dnum, 1);
      a.onchange = function () { send(p.id, 'pldt', dnum + ',' + a.value + ',' + b.value); };
      b.onchange = function () { send(p.id, 'pldt', dnum + ',' + a.value + ',' + b.value); };
      row.appendChild(pill); row.appendChild(a); row.appendChild(b);
      c6.appendChild(row);
      R.pld[dnum] = { a: a, b: b, pill: pill };
    });
    var clr = el('button', 'clearall', 'Alisin ang oras ng lahat');
    clr.onclick = function () {
      for (var k = 1; k <= 7; k++) {
        R.days[k] = false;
        if (R.pld[k]) R.pld[k].pill.className = 'pill';
      }
      send(p.id, 'pldays', '');
      send(p.id, 'plstart', '');
      send(p.id, 'plend', '');
    };
    c6.appendChild(clr);
    c6.appendChild(el('div', 'hint',
      'Gagana lang ang oras kapag naka-ON ang "I-lock ang power button". Sa loob ng itinakdang oras sarado ang power menu; pagtapos, normal na ang Power off.'));
    d.appendChild(c6);
  }

  /* ---- manage */
  d.appendChild(sec('Pangasiwaan'));
  var c7 = card();
  var mg = el('div', 'btns');
  var b1 = el('button', null, 'I-refresh ang phone');
  b1.onclick = function () { refresh(true); };
  mg.appendChild(b1);
  var b2 = el('button', null, 'I-restart');
  b2.onclick = function () { if (confirm('I-restart ang ' + p.name + '?')) send(p.id, 'restart', 1); };
  mg.appendChild(b2);
  var b3 = el('button', 'danger', 'I-shutdown');
  b3.onclick = function () { if (confirm('I-shutdown ang ' + p.name + '?')) send(p.id, 'shutdown', 1); };
  mg.appendChild(b3);
  var b4 = el('button', 'danger', 'Alisin sa hub');
  b4.onclick = function () {
    if (!confirm('Alisin ang ' + p.name + ' sa listahan?')) return;
    api('/api/phone/remove', { id: p.id }).then(function () { SEL = null; SIG = ''; refresh(true); });
  };
  mg.appendChild(b4);
  c7.appendChild(mg);
  if (p.error && !p.online) c7.appendChild(el('div', 'msg', p.error));
  d.appendChild(c7);
}

function batteryOf(st) {
  var v = Number(st && st.battery);
  return (isFinite(v) && v >= 0) ? Math.round(v) : -1;
}

/* ---------------------------------------------------------------- sync */
function sync() {
  if (!R) return;
  var p = sel();
  if (!p) return;
  var st = p.state || {};
  var list = document.getElementById('list');
  var items = list.querySelectorAll('.item');
  for (var i = 0; i < items.length && i < PHONES.length; i++) {
    var ph = PHONES[i], it = items[i];
    var dot = it.querySelector('.dot');
    if (dot) dot.className = 'dot' + (ph.online ? ' ok' : '');
    var b = it.querySelector('b'), s = it.querySelector('i');
    if (b) b.textContent = ph.name;
    if (s) s.textContent = hostName(ph) + (ph.online ? '' : ' · offline');
  }
  var nm = document.querySelector('.pname .t');
  if (nm) nm.textContent = p.name;
  var sub = document.querySelector('.psub');
  if (sub) {
    sub.textContent = p.online
      ? ((st.device || 'Android') + ' · Android ' + (st.android || '?') + ' · ' + hostName(p))
      : ('Offline · ' + hostName(p) + ' · ' + (p.error || 'hindi maabot'));
    sub.className = 'psub' + (p.online ? '' : ' bad');
  }
  if (R.guard && !stale(R.guard, 2000)) {
    R.guard.className = 'gpill' + (st.guard ? ' on' : '');
    R.guard.textContent = st.guard ? 'Guard on' : 'Guard off';
  }
  if (R.bat) {
    var bpc = batteryOf(st);
    R.bat.textContent = bpc < 0 ? '—' : (bpc + '%');
    R.bat.className = 'bchip' + (bpc >= 0 && bpc <= 15 ? ' low' : '');
    R.bat.style.display = (bpc < 0 || !p.online) ? 'none' : '';
  }
  if (!p.online) return;

  var v = st.vol || {}, k;
  for (k in R.vol) {
    if (!R.vol.hasOwnProperty(k)) continue;
    var ref = R.vol[k], pair = volPair(v[k]);
    if (Number(ref.rng.max) !== pair[1]) ref.rng.max = pair[1];
    if (!busyWith(ref.rng)) {
      ref.rng.value = pair[0];
      ref.val.textContent = pctOf(pair[0], pair[1]);
    }
    paint(ref.rng);
  }
  if (R.bright) {
    var br = R.bright.rng, bval = Number(st.brightness) || 50;
    if (!busyWith(br)) { br.value = bval; R.bright.val.textContent = bval + '%'; }
    paint(br);
  }
  if (R.timeout && document.activeElement !== R.timeout) {
    R.timeout.value = String(st.timeout || 30);
  }
  var flags = {
    guard: st.guard, agate: st.agate, vans: st.vans, spk: st.spk, sets: st.sets,
    shlock: st.shlock, wlock: st.wlock, lockair: st.lockair, airplane: st.airplane,
    powlock: st.powlock, locate: st.locate, auto: st.auto, rotation: st.rotation
  };
  for (k in R.tog) {
    if (!R.tog.hasOwnProperty(k)) continue;
    var node = R.tog[k];
    if (stale(node, 2000)) continue;
    node.className = 'sw' + (flags[k] ? ' on' : '');
  }
  /* Airplane mode: hindi mapipindot habang naka-ON ang guard mode at naka-lock ang Wi-Fi. */
  if (R.tog.airplane) {
    var wifiOnLock = !!(st.guard && st.wlock);
    R.tog.airplane.style.pointerEvents = wifiOnLock ? 'none' : '';
    R.tog.airplane.style.opacity = wifiOnLock ? '.4' : '';
  }
  var segBox = document.querySelector('.seg');
  if (segBox && !stale(segBox, 2000)) {
    var kids = segBox.getElementsByTagName('button');
    for (var j = 0; j < kids.length; j++) {
      kids[j].className = Number(kids[j].dataset.v) === Number(st.ringer) ? 'on' : '';
    }
  }
}

/* ---------------------------------------------------------------- dialogs */
function openAdd() {
  document.getElementById('aMsg').textContent = '';
  document.getElementById('aHost').placeholder = CLOUD
    ? 'Cloud ID ng phone (hal. 3f9a2c1d)' : 'IP ng phone (hal. 192.168.1.37)';
  document.getElementById('addDlg').showModal();
}
async function addPhone() {
  var d = await api('/api/phone/add', {
    name: document.getElementById('aName').value,
    host: document.getElementById('aHost').value,
    pin: document.getElementById('aPin').value
  });
  if (d.ok) {
    document.getElementById('addDlg').close();
    if (d.warning) alert('Naidagdag ang ' + ((d.phone && d.phone.name) || 'phone') + '. Pero: ' + d.warning);
    SIG = ''; refresh(true);
  } else document.getElementById('aMsg').textContent = d.error || 'May mali.';
}
async function scan() {
  var dlg = document.getElementById('scanDlg'), list = document.getElementById('scanList');
  list.innerHTML = '<div>Nag-i-scan… maghintay ng ilang segundo.</div>';
  document.getElementById('sMsg').textContent = '';
  dlg.showModal();
  document.querySelector('#scanDlg h2').textContent = CLOUD
    ? 'Mga phone na naka-cloud' : 'Nahanap sa Wi-Fi';
  var d = await api('/api/scan', {});
  list.innerHTML = '';
  if (!d.ok || !d.found || !d.found.length) {
    list.appendChild(el('div', null, d.error || (CLOUD
      ? 'Walang phone na naka-cloud link. Naka-ON ba ang Cloud link sa app?'
      : 'Walang nahanap na phone. Naka-ON ba ang web panel sa mga phone?')));
    return;
  }
  d.found.forEach(function (f) {
    var row = el('div');
    row.appendChild(el('span', null, f.name + '  (' + (f.cloud
      ? 'Cloud ' + f.host.replace('cloud:', '').substring(0, 8) : f.host) + ')'));
    if (f.added) row.appendChild(el('span', 'note', 'nakalista na'));
    else {
      var b = el('button', 'primary', 'Idagdag');
      b.onclick = async function () {
        var pin = prompt('PIN ng app sa ' + f.name + ':');
        if (pin === null) return;
        var r = await api('/api/phone/add', { name: f.name, host: f.host, pin: pin });
        if (r.ok) {
          b.textContent = 'ok';
          if (r.warning) alert(r.warning);
          SIG = ''; refresh(true);
        } else b.textContent = r.error || 'mali';
      };
      row.appendChild(b);
    }
    list.appendChild(row);
  });
}

refresh(true);
setInterval(function () { if (!document.hidden) refresh(false); }, 2000);
</script></body></html>"""


# ------------------------------------------------------------------- server

class Handler(BaseHTTPRequestHandler):
    server_version = "DeviceGuardHub/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    # --- helpers
    def send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in (extra or []):
            self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def json(self, payload, extra=None):
        self.send(200, json.dumps(payload, ensure_ascii=False), extra=extra)

    def body_json(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except Exception:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            return {}

    def cookies(self):
        out = {}
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            if "=" in part:
                name, value = part.split("=", 1)
                out[name.strip()] = value.strip()
        return out

    def session(self):
        return self.cookies().get(COOKIE, "")

    def authed(self):
        return HUB.session_ok(self.session())

    def require(self):
        if self.authed():
            return True
        self.json({"ok": False, "error": "Kailangan ng login."})
        return False

    # --- routes
    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", "/index.html"):
            if not HUB.has_password():
                return self.redirect("/setup")
            if not self.authed():
                return self.redirect("/login")
            self.send(200, DASH_HTML, "text/html; charset=utf-8")
            return
        if path == "/login":
            if not HUB.has_password():
                return self.redirect("/setup")
            page = LOGIN_HTML.substitute({
                "sub": "Mag-log in para makontrol ang mga phone.",
                "extra": "", "action": "Pumasok", "url": "/api/login",
                "js_extra": "",
                "note": '<p class="hint">Nakalimutan ang password? Isara ang hub '
                        '(Task Manager &gt; DeviceGuardHub.exe), tapos patakbuhin ang '
                        '<b>Reset password.bat</b> o <code>DeviceGuardHub.exe '
                        '--reset-password</code>.</p>'})
            self.send(200, page, "text/html; charset=utf-8")
            return
        if path == "/setup":
            if HUB.has_password():
                return self.redirect("/login")
            page = LOGIN_HTML.substitute({
                "sub": "Unang bukas: gumawa ng password para sa dashboard mo.",
                "extra": '<input type="password" id="p2" placeholder="Ulitin ang password">',
                "action": "Itakda ang password", "url": "/api/setup",
                "note": "",
                "js_extra": "var p2=document.getElementById('p2').value;"
                            "if(p!==p2){e.textContent='Hindi pareho ang password.';return;}"
                            "body.password2=p2;"})
            self.send(200, page, "text/html; charset=utf-8")
            return
        if path == "/api/state":
            if not self.require():
                return
            phones = HUB.phones()
            out = []
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(HUB.state, phones)) if phones else []
            for phone, (state, error) in zip(phones, results):
                out.append({
                    "id": phone["id"], "name": phone["name"], "host": phone["host"],
                    "cloud": is_cloud_phone(phone),
                    "online": state is not None, "state": state, "error": error,
                })
            self.json({"ok": True, "phones": out, "count": len(out),
                       "cloud": CLOUD_MODE, "time": time.strftime("%H:%M:%S")})
            return
        if path == "/favicon.ico":
            self.send(204, b"", "text/plain")
            return
        if path.startswith("/api/"):
            self.json({"ok": False, "error": "Hindi kilala ang endpoint."})
            return
        self.send(404, "Not found", "text/plain; charset=utf-8")

    def redirect(self, where):
        self.send(302, b"", "text/plain", extra=[("Location", where)])

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        body = self.body_json()

        if path == "/api/setup":
            if HUB.has_password():
                return self.json({"ok": False, "error": "May password na."})
            password = (body.get("password") or "").strip()
            if len(password) < 4:
                return self.json({"ok": False, "error": "Dapat 4+ characters ang password."})
            if password != (body.get("password2") or password):
                return self.json({"ok": False, "error": "Hindi pareho ang password."})
            HUB.set_password(password)
            token = HUB.new_session()
            return self.json({"ok": True}, extra=[("Set-Cookie",
                "%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d" % (COOKIE, token, SESSION_TTL))])

        if path == "/api/login":
            if not HUB.has_password():
                return self.json({"ok": False, "error": "Wala pang password."})
            if not HUB.login_ok((body.get("password") or "").strip()):
                time.sleep(0.4)
                return self.json({"ok": False, "error": "Mali ang password."})
            token = HUB.new_session()
            return self.json({"ok": True}, extra=[("Set-Cookie",
                "%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d" % (COOKIE, token, SESSION_TTL))])

        if path == "/api/logout":
            HUB.drop_session(self.session())
            return self.json({"ok": True}, extra=[("Set-Cookie",
                "%s=; Path=/; HttpOnly; Max-Age=0" % COOKIE)])

        if path == "/relay/poll":
            # Phone → hub: "may utos ba para sa akin?" (long-poll, hanggang RELAY_HOLD)
            rid = re.sub(r"[^a-f0-9]", "", str(body.get("id") or "").lower())[:64]
            if len(rid) < 16:
                return self.json({"ok": False, "error": "Maling phone id."})
            cmd = RELAY.poll(rid, str(body.get("name") or "")[:60],
                             str(body.get("model") or "")[:60], RELAY_HOLD)
            if cmd is None:
                return self.json({"ok": True, "rid": ""})
            return self.json({"ok": True, "rid": cmd["rid"], "method": cmd["method"],
                              "path": cmd["path"], "body": cmd["body"]})

        if path == "/relay/reply":
            # Phone → hub: ang sagot sa isang utos.
            cmdid = str(body.get("rid") or "")
            if not cmdid:
                return self.json({"ok": False, "error": "Kulang ang rid."})
            try:
                code = int(body.get("status") or 0)
            except Exception:
                code = 0
            RELAY.reply(cmdid, code, str(body.get("body") or ""))
            return self.json({"ok": True})

        if not self.require():
            return

        if path == "/api/quit":
            if CLOUD_MODE:
                return self.json({"ok": False,
                                  "error": "Naka-host ang hub — hindi ito pwedeng isara rito."})
            self.json({"ok": True})
            say("Nakatigil na (quit).")
            threading.Timer(0.4, lambda: os._exit(0)).start()
            return

        if path == "/api/set":
            phone_id = body.get("id") or ""
            key = (body.get("k") or "").strip()
            value = body.get("v")
            if not key:
                return self.json({"ok": False, "error": "Kulang ang setting."})
            if phone_id == "all":
                targets = HUB.phones()
            else:
                phone = HUB.find(phone_id)
                if not phone:
                    return self.json({"ok": False, "error": "Wala ang phone na iyon."})
                targets = [phone]
            errors = []
            states = {}
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(lambda ph: HUB.set_value(ph, key, value), targets))
            for phone, (error, state) in zip(targets, results):
                if error:
                    errors.append("%s: %s" % (phone["name"], error))
                elif state is not None:
                    states[phone["id"]] = state
            if errors:
                return self.json({"ok": False, "error": "\n".join(errors), "states": states})
            return self.json({"ok": True, "states": states})

        if path == "/api/phone/add":
            phone, error = HUB.add_phone(body.get("name"), body.get("host"), body.get("pin"))
            if error:
                return self.json({"ok": False, "error": error})
            # Subukan agad para malaman kung tama ang PIN at bukas ang web panel.
            state, warning = HUB.state(phone)
            return self.json({"ok": True, "phone": phone,
                              "warning": None if state is not None else warning})

        if path == "/api/phone/remove":
            ok = HUB.remove_phone(body.get("id") or "")
            return self.json({"ok": ok, "error": None if ok else "Wala ang phone."})

        if path == "/api/phone/update":
            phone = HUB.update_phone(body.get("id") or "", body.get("name"), body.get("pin"))
            return self.json({"ok": bool(phone), "phone": phone})

        if path == "/api/scan":
            cloud_hits = relay_scan()
            if CLOUD_MODE:
                return self.json({"ok": True, "found": cloud_hits, "error": None})
            found, error = scan_network()
            if error:
                return self.json({"ok": bool(cloud_hits), "found": cloud_hits,
                                  "error": None if cloud_hits else error})
            return self.json({"ok": True, "found": (found or []) + cloud_hits, "error": None})

        self.json({"ok": False, "error": "Hindi kilala ang endpoint."})


def panel_browser():
    """Edge o Chrome — para may app-style window (walang address bar at tab)."""
    paths = []
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"),
                 os.environ.get("LocalAppData")):
        if not base:
            continue
        paths.append(os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"))
        paths.append(os.path.join(base, "Google", "Chrome", "Application", "chrome.exe"))
    for path in paths:
        if os.path.isfile(path):
            return path
    return None


def open_panel(url):
    """Buksan ang dashboard sa sariling window (parang app), hindi sa browser tab."""
    exe = panel_browser()
    if exe:
        try:
            subprocess.Popen(
                [exe, "--app=" + url,
                 "--user-data-dir=" + os.path.join(DATA_DIR, "panel"),
                 "--no-first-run", "--no-default-browser-check",
                 "--window-size=1024,720"],
                close_fds=True)
            return
        except Exception:
            pass
    try:
        webbrowser.open(url)
    except Exception:
        pass


def port_busy(host, port):
    # Sinusubukang kumonekta: kung may tumatanggap, may hub (o ibang app) na doon.
    # Ginagamit ito dahil sa Windows ang SO_REUSEADDR ay nagpapahintulot ng
    # maraming instansya sa iisang port, kaya lumang build ang sumasagot.
    target = "127.0.0.1" if host in ("0.0.0.0", "", "localhost") else host
    try:
        sock = socket.create_connection((target, port), timeout=0.5)
    except OSError:
        return False
    sock.close()
    return True


def main():
    parser = argparse.ArgumentParser(description="Device Guard Hub para sa PC")
    parser.add_argument("--host", default="0.0.0.0",
                        help="0.0.0.0 = bukas sa network (default); 127.0.0.1 = PC lang")
    parser.add_argument("--port", type=int,
                        default=int(os.environ.get("PORT") or 1234))
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--cloud", action="store_true",
                        help="Cloud mode: para sa hosted hub (walang LAN scan o browser)")
    parser.add_argument("--reset-password", action="store_true",
                        help="Alisin ang password ng hub (nananatili ang mga phone)")
    args = parser.parse_args()

    global CLOUD_MODE
    CLOUD_MODE = CLOUD_MODE or args.cloud

    if args.reset_password:
        data = load_data()
        if data.get("password"):
            data["password"] = None
            save_data(data)
            say("Na-reset ang password ng hub.")
            message_box("Na-reset ang password ng Device Guard Hub.\n\n"
                        "Susunod na buksan, mag-set ka ng bagong password. "
                        "Nananatili ang listahan ng mga phone.")
        else:
            message_box("Wala pang password ang Device Guard Hub — bukas na ito.\n\n"
                        "Mag-set ng password sa unang bukas.")
        return

    # Kapag bukas sa lahat ng interface, ipakita ang LAN IP ng PC na ito — para
    # ito na rin ang itatype sa browser mula sa ibang PC (walang 127.0.0.1).
    if args.host in ("0.0.0.0", ""):
        shown = local_address() or "127.0.0.1"
    elif args.host == "localhost":
        shown = "127.0.0.1"
    else:
        shown = args.host
    url = "http://%s:%d" % (shown, args.port)
    if port_busy(args.host, args.port):
        if not args.no_browser:
            open_panel(url)
        say("May tumatakbo nang hub sa %s — hindi na nagbukas ng panibago." % url)
        message_box("Nakabukas na ang Device Guard Hub sa %s.\n\nHindi na ito nagbukas ng "
                    "pangalawang kopya. Kung luma ang itsura roon, isara muna ang "
                    "lumang hub (Task Manager > DeviceGuardHub.exe) bago buksan "
                    "ang bagong EXE." % url)
        return
    try:
        server = ThreadingHTTPServer((args.host, args.port), Handler)
    except OSError as err:
        # Karaniwang ibig sabihin: bukas na ang hub sa ibang window.
        if not args.no_browser:
            open_panel(url)
        say("Hindi mabuksan ang port %d: %s" % (args.port, err))
        message_box("Nakabukas na ang Device Guard Hub sa %s.\n\nKung wala kang nakikitang "
                    "hub doon, may ibang programang gumagamit ng port %d.\n\n"
                    "Para gumamit ng bagong password: isara muna ang lumang hub "
                    "(Task Manager > DeviceGuardHub.exe), tapos patakbuhin ang "
                    "Reset password.bat." % (url, args.port))
        return

    say("Device Guard Hub: %s" % url)
    say("Data file: %s" % DATA_FILE)
    if CLOUD_MODE:
        say("Cloud mode: buksan ang URL na ito sa browser saanman.")
    elif not args.no_browser:
        threading.Timer(0.8, lambda: open_panel(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        say("Nakatigil na.")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        detail = traceback.format_exc()
        say(detail)
        message_box("May error ang Device Guard Hub.\n\n%s\n\nNaka-save ang detalye sa:\n%s"
                    % (detail.strip().splitlines()[-1], LOG_FILE), error=True)
