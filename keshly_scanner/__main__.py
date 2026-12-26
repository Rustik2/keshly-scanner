"""Command-line entry points for a personal installation."""

import argparse
import json
import sys
from getpass import getpass
from pathlib import Path

from . import auth
from .pair import origin, pair


def main():
    parser = argparse.ArgumentParser(description="Keshly Scanner")
    parser.add_argument(
        "--profile", default="default", help="Название личного профиля ChatGPT"
    )
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("scan", help="Распознать один снимок").add_argument(
        "image", type=Path
    )
    modes.add_parser("pair", help="Подключить свой сервер").add_argument(
        "server", type=origin
    )
    modes.add_parser("window", help="Открыть окно подключения").add_argument(
        "server", type=origin
    )
    args = parser.parse_args()
    if args.mode == "window":
        from .window import launch

        launch(args.server, args.profile)
        return
    print(
        "Не отправляйте данные детей. Условия входа — https://openai.com/policies/sign-in-with-chatgpt-terms/",
        file=sys.stderr,
    )
    print(
        "Keshly Scanner · Лимиты и использование плана — " + auth.USAGE_URL,
        file=sys.stderr,
    )
    if args.mode == "pair":
        print("Личный сервер", args.server, file=sys.stderr)
        print(
            "Перенести сеанс на этот сервер и разрешить фоновое распознавание своих снимков "
            "в ChatGPT до отключения или перезапуска сканера?",
            file=sys.stderr,
        )
        if input("Для согласия введите да > ").strip().casefold() != "да":
            return
        pair(
            args.server,
            getpass("Одноразовый код > "),
            consent=True,
            profile_name=args.profile,
        )
        print("Сервер подключён. Компьютер можно выключить.", file=sys.stderr)
        return
    print(
        "Фото будет передано в OpenAI для распознавания через ваш план ChatGPT. "
        "Предварительно закройте номера карт и другие личные данные.",
        file=sys.stderr,
    )
    if input("Для согласия введите да > ").strip().casefold() != "да":
        return
    with args.image.open("rb") as file:
        data = file.read(10 * 1024**2 + 1)
    if len(data) > 10 * 1024**2:
        raise auth.ScannerError("Снимок превышает 10 МБ.")
    runtime = auth.Runtime(auth.local_host_id())
    profile = auth.login(args.profile)
    try:
        runtime.import_session(profile)
        print("Аккаунт", runtime.account(), file=sys.stderr)
        print(json.dumps(runtime.analyze(data), ensure_ascii=False))
    finally:
        profile.clear()
        runtime.disconnect()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, EOFError, KeyboardInterrupt):
        sys.exit("Проверьте файл или повторите подключение.")
    except auth.ScannerError as exc:
        sys.exit(str(exc))
