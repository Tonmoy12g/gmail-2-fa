# -*- coding: utf-8 -*-
"""
AKANE 2FA Code Bot (simple)
---------------------------
/start দিলে welcome মেসেজ। এরপর শুধু 2FA key (secret) পেস্ট করলেই OTP কোড দেবে।
কোনো বাটন/অপশন নেই। Python 3.8+ লাগবে, কোনো pip install লাগবে না।

চালানোর নিয়ম:
  1. @BotFather থেকে নতুন বট বানিয়ে TOKEN নিন
  2. BOT_TOKEN নামে এনভায়রনমেন্ট ভেরিয়েবল সেট করুন
     (Render হলে: Environment → BOT_TOKEN = টোকেন; লোকাল হলে: set BOT_TOKEN=টোকেন)
  3. python bot.py
"""

import base64
import hashlib
import hmac
import json
import os
import re
import struct
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
API = "https://api.telegram.org/bot" + BOT_TOKEN

WELCOME = (
    "🔐 <b>AKANE 2FA Bot-এ স্বাগতম!</b>\n\n"
    "Gmail-এর 2FA key (secret) পেস্ট করুন — আমি সাথে সাথে লগইন কোড (OTP) দিয়ে দেব।\n\n"
    "📌 Key হলো 2FA সেটআপের সময় দেওয়া লম্বা কোড, যেমন:\n"
    "<code>JBSWY3DPEHPK3PXP</code>\n\n"
    "⏳ কোড প্রতি ৩০ সেকেন্ডে নতুন হয় — নতুন কোড লাগলে key আবার পেস্ট করুন।"
)


def normalize_secret(raw):
    s = re.sub(r"[\s\-]", "", raw).upper()
    if not re.fullmatch(r"[A-Z2-7]+=*", s):
        return None
    s = s.rstrip("=")
    try:
        key = base64.b32decode(s + "=" * ((-len(s)) % 8))
    except Exception:
        return None
    if len(key) < 8:
        return None
    return s


def secret_from_text(text):
    text = text.strip()
    if text.lower().startswith("otpauth://"):
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(text).query)
        sec = (q.get("secret") or [""])[0]
        return normalize_secret(sec) if sec else None
    return normalize_secret(text)


def totp(secret, digits=6, period=30, t=None):
    key = base64.b32decode(secret + "=" * ((-len(secret)) % 8))
    counter = int((time.time() if t is None else t) // period)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    num = struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF
    return str(num % (10 ** digits)).zfill(digits)


def api_call(method, payload):
    req = urllib.request.Request(
        API + "/" + method,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception as e:
        print("API error:", method, e)
        return {"ok": False}


def send(chat_id, text):
    api_call("sendMessage", {"chat_id": chat_id, "text": text, "parse_mode": "HTML",
                             "disable_web_page_preview": True})


def handle_message(msg):
    chat_id = msg["chat"]["id"]
    text = (msg.get("text") or "").strip()
    if not text:
        return
    if text.startswith("/start") or text.startswith("/help"):
        send(chat_id, WELCOME)
        return
    secret = secret_from_text(text)
    if not secret:
        send(chat_id, "❌ এটা 2FA key মনে হচ্ছে না।\n2FA সেটআপের secret পেস্ট করুন (অক্ষর A–Z আর 2–7), যেমন:\n<code>JBSWY3DPEHPK3PXP</code>")
        return
    code = totp(secret)
    left = 30 - int(time.time()) % 30
    send(chat_id, "🔐 লগইন কোড: <code>{code}</code>\n⏳ মেয়াদ আর <b>{left}</b> সেকেন্ড\n\nনতুন কোড লাগলে key আবার পেস্ট করুন।".format(code=code, left=left))


def keep_alive():
    # Render-এ free web service ঘুমিয়ে যায় না যদি UptimeRobot পিং করে।
    port = int(os.getenv("PORT", "0") or 0)
    if not port:
        return

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"AKANE 2FA bot is alive"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    threading.Thread(target=HTTPServer(("0.0.0.0", port), Handler).serve_forever, daemon=True).start()
    print("keep-alive server on port", port)


def main():
    if not BOT_TOKEN:
        print("BOT_TOKEN environment variable সেট করুন! Render → Environment → BOT_TOKEN = আপনার বটের টোকেন।")
        return
    keep_alive()
    print("AKANE 2FA bot running...")
    offset = 0
    while True:
        res = api_call("getUpdates", {"offset": offset, "timeout": 30})
        if not res.get("ok"):
            time.sleep(3)
            continue
        for upd in res.get("result", []):
            offset = upd["update_id"] + 1
            try:
                if "message" in upd:
                    handle_message(upd["message"])
            except Exception as e:
                print("handler error:", e)


if __name__ == "__main__":
    main()