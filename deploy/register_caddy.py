"""Регистрирует публичный HTTPS-хост для приложения через Caddy Admin API.

Скрипт идемпотентен: можно вызывать при каждом деплое и после перезагрузки.
На VPS из задания Caddy слушает административный API на 127.0.0.1:2019.
"""

from __future__ import annotations

import json
import os
import urllib.request

BASE = "http://127.0.0.1:2019/config/"
HOST = os.getenv("PUBLIC_HOST", "password.213-159-215-34.sslip.io")
UPSTREAM = os.getenv("APP_UPSTREAM", "127.0.0.1:8000")


def get_config() -> dict:
    with urllib.request.urlopen(BASE, timeout=5) as response:
        return json.load(response)  # type: ignore[no-any-return]


def post_config(config: dict) -> None:
    data = json.dumps(config).encode()
    request = urllib.request.Request(
        BASE,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        response.read()


def main() -> None:
    config = get_config()
    apps = config.setdefault("apps", {})

    http = apps.setdefault("http", {})
    servers = http.setdefault("servers", {})
    server = servers.setdefault("srv0", {})
    routes = server.setdefault("routes", [])

    route_exists = any(
        host in match.get("host", [])
        for route in routes
        for match in route.get("match", [])
        for host in [HOST]
    )
    if not route_exists:
        routes.insert(
            0,
            {
                "handle": [
                    {
                        "handler": "subroute",
                        "routes": [
                            {
                                "handle": [
                                    {
                                        "handler": "reverse_proxy",
                                        "upstreams": [{"dial": UPSTREAM}],
                                    }
                                ]
                            }
                        ],
                    }
                ],
                "match": [{"host": [HOST]}],
                "terminal": True,
            },
        )

    tls = apps.setdefault("tls", {})
    policies = tls.setdefault("automation", {}).setdefault("policies", [])
    if not any(HOST in policy.get("subjects", []) for policy in policies):
        policies.append({"subjects": [HOST]})

    post_config(config)
    print(f"Caddy: {HOST} -> {UPSTREAM}: маршрут зарегистрирован")


if __name__ == "__main__":
    main()
