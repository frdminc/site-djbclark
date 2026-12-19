#!/usr/bin/env python3
"""Manage the dedicated Hermes Funnel route and verify held Tailscale state."""

import argparse
import http.client
import json
import os
import re
import subprocess
import sys
from copy import deepcopy


PORT = "8443"
PATH = "/hermes-mcp"
BACKEND = "http://127.0.0.1:18791"


def tailscale_json(cli, *args):
    output = subprocess.check_output([cli, *args, "--json"], text=True, timeout=15)
    parsed = json.loads(output)
    if not isinstance(parsed, dict):
        raise ValueError("Tailscale configuration must be a JSON object")
    return parsed


def without_hermes(config, address):
    unchanged = deepcopy(config)
    for section, key in (("Web", address), ("AllowFunnel", address), ("TCP", PORT)):
        if section in unchanged:
            unchanged[section].pop(key, None)
            if not unchanged[section]:
                del unchanged[section]
    return unchanged


def port_allocated(config):
    """Report any 8443 listener, including transient or foreign routes."""
    for key in ("Web", "TCP", "AllowFunnel", "Foreground"):
        if not isinstance(config.get(key, {}), dict):
            raise ValueError(f"Tailscale {key} configuration is not an object")
    for foreground in config.get("Foreground", {}).values():
        if not isinstance(foreground, dict) or port_allocated(foreground):
            raise ValueError(
                "Tailscale port 8443 has an unknown or foreground allocation"
            )
    return PORT in config.get("TCP", {}) or any(
        key.endswith(f":{PORT}")
        for group in ("Web", "AllowFunnel")
        for key in config.get(group, {})
    )


def state(config, address):
    """Return whether the owned route is healthy. Refuse an occupied 8443."""
    port_allocated(config)
    web = config.get("Web", {})
    funnels = config.get("AllowFunnel", {})
    if any(key.endswith(f":{PORT}") and key != address for key in (*web, *funnels)):
        raise ValueError("Tailscale port 8443 is assigned to another host")
    tcp = config.get("TCP", {}).get(PORT)
    if PORT in config.get("TCP", {}) and tcp != {"HTTPS": True}:
        raise ValueError("Tailscale port 8443 has a different listener")
    route = web.get(address)
    if route is None:
        if tcp is not None or address in funnels or address in web:
            raise ValueError(
                "Tailscale port 8443 is allocated without a verified Hermes handler"
            )
        return False
    expected = {"Handlers": {PATH: {"Proxy": BACKEND}}}
    if route != expected:
        raise ValueError("Tailscale port 8443 has a different handler")
    return tcp == {"HTTPS": True} and funnels.get(address) is True


def verify_auth_listener():
    connection = http.client.HTTPConnection("127.0.0.1", 18791, timeout=5)
    try:
        connection.request("GET", PATH)
        if connection.getresponse().status != 401:
            raise ValueError(
                "Hermes MCP frontend did not refuse unauthenticated access"
            )
    finally:
        connection.close()


def host_config(cli):
    status = tailscale_json(cli, "status")
    hostname = (status.get("Self") or {}).get("DNSName", "").rstrip(".")
    if not re.fullmatch(r"vps-hub\.[a-z0-9-]+\.ts\.net", hostname):
        raise ValueError("Tailscale is not reporting the vps-hub DNS identity")
    return hostname, tailscale_json(cli, "serve", "status")


def verify_serve_routes(config, hostname):
    for port, expected in (
        ("443", "http://127.0.0.1:8642"),
        ("7263", "http://127.0.0.1:7263"),
    ):
        key = f"{hostname}:{port}"
        handler = config.get("Web", {}).get(key, {}).get("Handlers", {}).get("/", {})
        if (
            config.get("TCP", {}).get(port) != {"HTTPS": True}
            or handler.get("Proxy") != expected
            or config.get("AllowFunnel", {}).get(key, False) is not False
        ):
            raise ValueError(
                f"Tailscale Serve route on {port} differs from its reviewed tailnet configuration"
            )


def check_held(config, hostname):
    if port_allocated(config):
        raise ValueError("Tailscale port 8443 must be unallocated")
    verify_serve_routes(config, hostname)


def reconcile(cli):
    hostname, before = host_config(cli)
    address = f"{hostname}:{PORT}"
    healthy = state(before, address)
    verify_serve_routes(before, hostname)
    verify_auth_listener()
    if healthy:
        print("Hermes Funnel route verified")
        return
    subprocess.run(
        [
            cli,
            "funnel",
            "--bg",
            "--yes",
            f"--https={PORT}",
            f"--set-path={PATH}",
            BACKEND,
        ],
        check=True,
        timeout=30,
    )
    after = tailscale_json(cli, "serve", "status")
    if not state(after, address):
        raise ValueError("Hermes Funnel route failed readback")
    if without_hermes(before, address) != without_hermes(after, address):
        raise ValueError("an unrelated Tailscale route changed during Hermes repair")
    print("Hermes Funnel route restored and other Tailscale routes preserved")


def remove_route(cli):
    for name in ("cutover.ready", "funnel.ready"):
        if os.path.lexists(f"/var/lib/hermes-migration/{name}"):
            raise ValueError(f"clear {name} before removing the Hermes route")
    for unit in ("hermes-funnel.timer", "hermes-funnel.service"):
        observed = subprocess.check_output(
            ["systemctl", "show", unit, "--property=ActiveState", "--value"],
            text=True,
            timeout=5,
        ).strip()
        if observed not in ("inactive", "failed"):
            raise ValueError(f"stop {unit} before removing the Hermes route")

    hostname, before = host_config(cli)
    address = f"{hostname}:{PORT}"
    healthy = state(before, address)
    verify_serve_routes(before, hostname)
    if not port_allocated(before):
        return
    if before.get("TCP", {}).get(PORT) != {"HTTPS": True}:
        raise ValueError("Tailscale port 8443 has an incomplete Hermes listener")
    operation = "funnel" if healthy else "serve"
    subprocess.run(
        [
            cli,
            operation,
            "--bg",
            "--yes",
            f"--https={PORT}",
            f"--set-path={PATH}",
            "off",
        ],
        check=True,
        timeout=30,
    )
    after = tailscale_json(cli, "serve", "status")
    check_held(after, hostname)
    if without_hermes(before, address) != without_hermes(after, address):
        raise ValueError("an unrelated Tailscale route changed during Hermes removal")
    print("Hermes Funnel route removed and other Tailscale routes preserved")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tailscale")
    parser.add_argument("action", choices=("reconcile", "check-held", "remove"))
    args = parser.parse_args()
    try:
        if args.action == "check-held":
            hostname, config = host_config(args.tailscale)
            check_held(config, hostname)
        elif args.action == "remove":
            remove_route(args.tailscale)
        else:
            reconcile(args.tailscale)
    except (AttributeError, OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"hermes-funnel: {error}")
