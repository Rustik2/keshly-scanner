"""Local enrollment window. The browser handles the pairing code, never the OAuth tokens."""

import hmac
import html
import json
import secrets
import socket
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import auth
from .pair import origin, pair

PAGE = """<!doctype html><html lang="ru"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Keshly Scanner</title>
<style>
:root{color-scheme:light dark;--ink:#171b23;--muted:#606a79;--paper:white;--bg:#f2f4f8;--blue:#0576ed}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;display:grid;min-height:100dvh;place-items:center;padding:18px}
main{background:var(--paper);width:min(448px,100%);border-radius:28px;padding:clamp(20px,5vw,34px)}
header{display:flex;gap:12px;align-items:center;font-size:17px;font-weight:600}
svg{background:var(--blue);border-radius:13px;padding:8px;color:white}
h1{font-size:28px;line-height:1.16;letter-spacing:-.8px;margin:26px 0 10px}
p{margin:8px 0 16px;color:var(--muted);font-size:15px}strong{font-weight:600}a{color:var(--blue);text-decoration:none}
small{display:block;color:var(--muted);font-size:13px;overflow-wrap:anywhere}
input[type=text]{display:block;appearance:none;width:100%;padding:14px 8px;background:var(--bg);border:none;border-radius:14px;color:var(--ink);text-align:center;letter-spacing:.055em;font:600 clamp(15px,4vw,21px)/1.25 ui-monospace,monospace;text-transform:uppercase;margin:18px 0 12px}
label{display:flex;gap:9px;align-items:start;font-size:14px;margin:18px 0}
input[type=checkbox]{width:19px;height:19px;margin:1px 0;flex-shrink:0;accent-color:var(--blue)}
button{border:0;border-radius:14px;min-height:49px;color:white;background:var(--blue);font-family:inherit;font-size:16px;font-weight:600;cursor:pointer;width:100%}
button:disabled{opacity:.48;cursor:default}button:active{opacity:.8}
footer{margin-top:16px}footer p{margin:8px 0 0;font-size:13px}
#error{color:#d14634;font-size:14px}#error:empty{display:none}[hidden]{display:none!important}
@media(prefers-color-scheme:dark){:root{--ink:#fafafa;--paper:#1c1d20;--bg:#101114;--muted:#adb3be;--blue:#339aff}}
</style>
<main><header><svg width="42" height="42" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.8" fill="none" stroke-linecap="round" stroke-linejoin="round"><path d="M3 8V5q0-2 2-2h3m8 0h3q2 0 2 2v3m0 8v3q0 2-2 2h-3m-8 0H5q-2 0-2-2v-3M3 12h18M8 8h8M8 16h5"/></svg>Keshly Scanner</header>
<section id="start"><h1>Подключить сервер</h1>
<p>В приложении откройте «Настройки» → «ChatGPT на сервере». Получите одноразовый код и введите его здесь.</p>
<small>Ваш сервер · __SERVER__</small>
<form autocomplete="off">
<input id="code" type="text" aria-label="Код подключения" placeholder="XXXX XXXX XXXX XXXX" maxlength="24" autocomplete="off" spellcheck="false" autocapitalize="characters" autofocus>
<small>Не вводите коды, полученные от других людей.</small>
<label><input type="checkbox" id="allow" autocomplete="off"><span>Разрешаю перенести сессию на мой сервер и отправлять в OpenAI мои новые чеки и скриншоты в фоне по моей подписке ChatGPT.</span></label>
<p id="error" role="alert"></p><button disabled>Войти через ChatGPT</button>
</form>
<footer><small>Сессия хранится в памяти сервера до перезапуска или отключения. OpenAI увидит всё, что видно на снимке. Закройте личные данные и реквизиты карт. Не отправляйте данные детей.</small>
<p><a href="https://openai.com/policies/sign-in-with-chatgpt-terms/" target="_blank" rel="noreferrer">Условия входа</a> · <a href="https://openai.com/policies/privacy-policy/" target="_blank" rel="noreferrer">Конфиденциальность</a></p></footer></section>
<section id="done" hidden><h1>Сервер подключён</h1>
<p>Окно можно закрыть, а компьютер выключить. Снимки будут обрабатываться по вашему плану ChatGPT или за счёт доступных кредитов.</p>
<p><a href="https://chatgpt.com/settings/usage" target="_blank" rel="noreferrer">Управление лимитами ChatGPT</a></p>
<small>Отключить распознавание можно в настройках приложения. После перезапуска сканера потребуется новый вход.</small></section>
</main>
<script nonce="__NONCE__">
const token=location.hash.slice(1);history.replaceState(null,'','/');
const $=id=>document.getElementById(id), code=$('code'), allow=$('allow'), button=document.querySelector('button');
let busy=false;
function update(){
 const raw=code.value.toUpperCase().replace(/[\\s-]/g,'');
 if(document.activeElement!==code||code.selectionStart===code.value.length)code.value=(raw.match(/.{1,4}/g)||[]).join(' ');
 button.disabled=busy||!allow.checked||!/^[A-Z2-7]{16}$/.test(raw)||!token;
}
code.oninput=allow.onchange=update;update();
if(!token)$('error').textContent='Откройте Keshly Scanner заново, чтобы начать вход.';
document.querySelector('form').onsubmit=async event=>{
 event.preventDefault();if(button.disabled)return;
 busy=true;update();code.disabled=allow.disabled=true;$('error').textContent='';
 button.textContent='Подтвердите вход в браузере…';
 try{
   const response=await fetch('/pair',{method:'POST',headers:{'Content-Type':'application/json','X-Window':token},body:JSON.stringify({code:code.value,consent:allow.checked})});
   const body=await response.json();
   if(!body.ok){$('error').textContent=body.error||'Проверьте код и повторите попытку.';return}
   code.value='';$('start').hidden=true;$('done').hidden=false;
 }catch{$('error').textContent='Проверьте статус в приложении. Если вход не выполнен, откройте Keshly Scanner снова.'}
 finally{busy=false;code.disabled=allow.disabled=false;button.textContent='Войти через ChatGPT';update()}
};
</script></html>"""


class Window(ThreadingHTTPServer):
    allow_reuse_address = False

    def __init__(self, url, profile_name="default"):
        self.url = origin(url)
        self.profile_name = profile_name
        self.token = secrets.token_urlsafe(32)
        self.busy = threading.Lock()
        self.finished = threading.Event()
        super().__init__(("127.0.0.1", 0), View)
        self.host = "127.0.0.1:" + str(self.server_port)
        self.timeout = 0.5

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, *args):
        pass


class View(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *args):
        pass

    def reply(self, data, status=200, nonce=""):
        self.send_response_only(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; "
            "connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'",
        )
        if isinstance(data, dict):
            self.send_header("Content-Type", "application/json")
            body = json.dumps(data).encode()
        else:
            self.send_header("Content-Type", "text/html; charset=utf-8")
            body = data.encode()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/" or self.headers.get("Host") != self.server.host:
            return self.reply({}, 404)
        nonce = secrets.token_urlsafe(24)
        page = PAGE.replace("__NONCE__", nonce).replace(
            "__SERVER__", html.escape(self.server.url)
        )
        self.reply(page, nonce=nonce)

    def do_POST(self):
        app = self.server
        if (
            self.path != "/pair"
            or self.headers.get("Host") != app.host
            or self.headers.get("Origin") != "http://" + app.host
            or self.headers.get("Content-Type") != "application/json"
            or not hmac.compare_digest(
                self.headers.get("X-Window", "").encode(), app.token.encode()
            )
            or app.finished.is_set()
            or not app.busy.acquire(blocking=False)
        ):
            return self.reply({}, 403)
        try:
            size = int(self.headers["Content-Length"])
            if not 0 < size <= 256 or self.headers.get("Transfer-Encoding"):
                return self.reply({}, 400)
            data = json.loads(self.rfile.read(size))
            if set(data) != {"code", "consent"} or not isinstance(data["code"], str):
                return self.reply({}, 400)
            pair(
                app.url,
                data["code"],
                consent=data["consent"],
                profile_name=app.profile_name,
            )
            app.finished.set()
            self.reply({"ok": True})
        except auth.ScannerError as exc:
            self.reply({"error": str(exc)}, 400)
        except Exception:
            self.reply({}, 400)
        finally:
            app.busy.release()


def launch(url, profile_name="default"):
    with Window(url, profile_name) as app:
        if not webbrowser.open("http://" + app.host + "/#" + app.token):
            raise auth.ScannerError("Не удалось открыть браузер.")
        deadline = time.monotonic() + 1200
        while app.busy.locked() or (
            not app.finished.is_set() and time.monotonic() < deadline
        ):
            app.handle_request()
