"""One-time enrollment from a local browser to the user's own HTTPS origin."""

import base64
import json
import re
import time

import httpx
from nacl.public import PublicKey, SealedBox

from . import auth


def origin(url: str) -> str:
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:[1-9][0-9]{0,4})?/?", url):
        raise ValueError("Укажите свой HTTPS-сервер без пути и параметров.")
    return url.rstrip("/")


def envelope(key: str, profile: dict) -> str:
    public = PublicKey(base64.b64decode(key, validate=True))
    packet = {"at": int(time.time()), "purpose": "scanner-v1", "profile": profile}
    encrypted = SealedBox(public).encrypt(json.dumps(packet, separators=(",", ":")).encode())
    return base64.b64encode(encrypted).decode()


def pair(url, code, *, consent, profile_name="default"):
    if consent is not True:
        raise auth.ScannerError("Требуется согласие на обработку снимков.")
    base = origin(url) + "/api/scanner"
    code = re.sub(r"[\s-]", "", code).upper()
    if not re.fullmatch("[A-Z2-7]{16}", code):
        raise auth.ScannerError("Введите все 16 символов кода из приложения.")
    try:
        with httpx.Client(trust_env=False, follow_redirects=False, timeout=12) as client:
            info = client.post(base + "/pair-info", json={"code": code})
            if info.status_code == 403:
                raise auth.ScannerError("Код неверный или истёк. Получите новый в приложении.")
            if info.status_code == 429:
                raise auth.ScannerError("Слишком много попыток. Подождите минуту.")
            info.raise_for_status()
            key = info.json()["key"]
            PublicKey(base64.b64decode(key, validate=True))
    except auth.ScannerError:
        raise
    except FileNotFoundError:
        raise auth.ScannerError(
            "Не найден файл для защищённого соединения. Откройте обновлённую версию Keshly Scanner."
        ) from None
    except httpx.TimeoutException:
        raise auth.ScannerError("Сервер не ответил вовремя. Повторите попытку.") from None
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        if status == 503:
            raise auth.ScannerError(
                "Сканер на сервере временно недоступен. Проверьте статус в приложении."
            ) from None
        raise auth.ScannerError(f"Сервер не принял запрос подключения (HTTP {status}).") from None
    except (httpx.RequestError, OSError):
        raise auth.ScannerError(
            "Не удалось установить защищённое соединение. Проверьте сеть и время на компьютере."
        ) from None
    except Exception:
        raise auth.ScannerError(
            "Сервер прислал некорректный ключ подключения. Вход остановлен."
        ) from None

    profile = auth.login(profile_name)
    try:
        box = envelope(key, profile)
        if len(box) > 32768:
            raise ValueError()
        with httpx.Client(trust_env=False, follow_redirects=False, timeout=25) as client:
            answer = client.post(base + "/connect", json={"code": code, "box": box})
            if answer.status_code == 200 and answer.json()["connected"] is True:
                return
    except Exception:
        pass
    finally:
        profile.clear()
    raise auth.ScannerError(
        "Не удалось подтвердить подключение. Проверьте статус в приложении. Если оно отключено, "
        "отзовите разрешение в ChatGPT и повторите вход с новым кодом."
    )
