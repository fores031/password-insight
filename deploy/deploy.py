"""Деплой проекта на VPS по SSH.

Параметры подключения берутся из переменных окружения, чтобы пароль
не попадал в исходный код:

    VPS_HOST=... VPS_USER=... VPS_PASSWORD=... python deploy/deploy.py

Дополнительно:
    APP_PORT=8000  # порт приложения на сервере
"""

from __future__ import annotations

import os
import posixpath
import sys
from pathlib import Path

import paramiko

LOCAL_ROOT = Path(__file__).resolve().parent.parent
SKIP_NAMES = {".idea", ".venv", "venv", "__pycache__", ".pytest_cache", ".git"}
SKIP_SUFFIXES = {".pyc", ".log", ".pid"}


def require_env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise SystemExit(f"Не задана переменная окружения {name}")
    return value


def mkdir_p(sftp: paramiko.SFTPClient, remote_dir: str) -> None:
    parts = [p for p in remote_dir.split("/") if p]
    current = ""
    for part in parts:
        current = posixpath.join(current, part) if current else "/" + part
        try:
            sftp.stat(current)
        except IOError:
            sftp.mkdir(current)


def upload_tree(sftp: paramiko.SFTPClient, local: Path, remote: str) -> None:
    for item in sorted(local.iterdir()):
        if item.name in SKIP_NAMES or item.suffix in SKIP_SUFFIXES:
            continue
        target = posixpath.join(remote, item.name)
        if item.is_dir():
            mkdir_p(sftp, target)
            upload_tree(sftp, item, target)
        else:
            sftp.put(str(item), target)


def run(client: paramiko.SSHClient, command: str, timeout: int = 180) -> str:
    _, stdout, stderr = client.exec_command(command, timeout=timeout)
    out = stdout.read().decode(errors="replace")
    err = stderr.read().decode(errors="replace")
    if err.strip():
        print("[stderr]", err.strip(), file=sys.stderr)
    return out


def main() -> None:
    host = require_env("VPS_HOST")
    user = require_env("VPS_USER")
    password = require_env("VPS_PASSWORD")
    port = int(os.getenv("VPS_PORT", "22"))
    app_port = os.getenv("APP_PORT", "8000")

    remote_root = f"/home/{user}/password-analyzer"

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host, port=port, username=user, password=password, timeout=20)

    try:
        sftp = client.open_sftp()
        mkdir_p(sftp, remote_root)
        print(f"Загрузка в {remote_root} ...")
        upload_tree(sftp, LOCAL_ROOT, remote_root)
        sftp.close()

        print("Установка зависимостей ...")
        run(
            client,
            f"cd {remote_root} && python3 -m pip install --user --break-system-packages -q -r requirements.txt",
            timeout=300,
        )

        print("Настройка автозапуска ...")
        run(client, f"chmod +x {remote_root}/deploy/start.sh")
        cron_start = f"@reboot {remote_root}/deploy/start.sh"
        cron_caddy = (
            f"@reboot sleep 10 && python3 {remote_root}/deploy/register_caddy.py"
        )
        run(
            client,
            "crontab -l 2>/dev/null | grep -v 'password-analyzer/deploy/' "
            f"> /tmp/cron_pa_{user}; "
            f"printf '%s\\n' '{cron_start}' '{cron_caddy}' >> /tmp/cron_pa_{user}; "
            f"crontab /tmp/cron_pa_{user}; rm -f /tmp/cron_pa_{user}",
        )

        print("Перезапуск приложения ...")
        run(client, f"cd {remote_root} && if [ -f app.pid ]; then kill $(cat app.pid) 2>/dev/null || true; fi")
        run(client, f"cd {remote_root} && bash deploy/start.sh")
        run(client, "sleep 2")

        health = run(
            client,
            "python3 -c 'import urllib.request;"
            f'print(urllib.request.urlopen("http://127.0.0.1:{app_port}/health", timeout=5).read().decode())\'',
        )
        print("Health-check:", health.strip())

        print("Регистрация HTTPS-хоста в Caddy ...")
        run(client, f"cd {remote_root} && python3 deploy/register_caddy.py")

        public_host = os.getenv("PUBLIC_HOST", "password.213-159-215-34.sslip.io")
        print(f"Готово: https://{public_host}")
    finally:
        client.close()


if __name__ == "__main__":
    main()
