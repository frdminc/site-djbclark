from copy import deepcopy
from pathlib import Path
import runpy

import pytest


MODULE = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "nixos" / "vps-hub" / "hermes-funnel.py")
)


def test_reconcile_restores_only_the_dedicated_https_path(monkeypatch):
    endpoint = "vps-hub.example.ts.net"
    address = f"{endpoint}:8443"
    before = {
        "TCP": {"443": {"HTTPS": True}, "7263": {"HTTPS": True}},
        "Web": {
            f"{endpoint}:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8642"}}},
            f"{endpoint}:7263": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:7263"}}},
        },
    }
    after = deepcopy(before)
    after["TCP"]["8443"] = {"HTTPS": True}
    after["Web"][address] = {
        "Handlers": {"/hermes-mcp": {"Proxy": "http://127.0.0.1:18791"}}
    }
    after["AllowFunnel"] = {address: True}
    config = iter([before, after])
    calls = []
    scope = MODULE["reconcile"].__globals__
    monkeypatch.setitem(scope, "verify_auth_listener", lambda: None)
    monkeypatch.setitem(
        scope,
        "tailscale_json",
        lambda _cli, *args: (
            {"Self": {"DNSName": f"{endpoint}."}}
            if args == ("status",)
            else next(config)
        ),
    )
    monkeypatch.setattr(
        scope["subprocess"], "run", lambda args, **_: calls.append(args)
    )

    MODULE["reconcile"]("tailscale")
    assert calls == [
        [
            "tailscale",
            "funnel",
            "--bg",
            "--yes",
            "--https=8443",
            "--set-path=/hermes-mcp",
            "http://127.0.0.1:18791",
        ]
    ]


def test_different_handler_is_reported_as_occupied():
    address = "vps-hub.example.ts.net:8443"
    config = {
        "TCP": {"8443": {"HTTPS": True}},
        "Web": {
            address: {"Handlers": {"/separate": {"Proxy": "http://127.0.0.1:9000"}}}
        },
    }
    with pytest.raises(ValueError, match="different handler"):
        MODULE["state"](config, address)


@pytest.mark.parametrize(
    "allocation",
    [
        {"TCP": {"8443": {"HTTPS": True}}},
        {"Web": {"foreign.example.ts.net:8443": {}}},
        {"AllowFunnel": {"vps-hub.example.ts.net:8443": False}},
        {"Foreground": {"session": {"TCP": {"8443": {"HTTPS": True}}}}},
    ],
)
def test_held_rejects_all_8443_allocations(allocation):
    with pytest.raises(ValueError, match="8443"):
        MODULE["check_held"](allocation, "vps-hub.example.ts.net")


def test_held_requires_the_unchanged_serve_routes():
    with pytest.raises(ValueError, match="Serve route on 443"):
        MODULE["check_held"]({}, "vps-hub.example.ts.net")


def test_remove_refuses_to_mutate_a_foreign_handler(monkeypatch):
    address = "vps-hub.example.ts.net"
    config = {
        "TCP": {"8443": {"HTTPS": True}},
        "Web": {
            f"{address}:8443": {
                "Handlers": {"/separate": {"Proxy": "http://127.0.0.1:9000"}}
            }
        },
    }
    scope = MODULE["remove_route"].__globals__
    monkeypatch.setattr(scope["os"].path, "lexists", lambda _path: False)
    monkeypatch.setattr(
        scope["subprocess"], "check_output", lambda *args, **kwargs: "inactive\n"
    )
    monkeypatch.setitem(scope, "host_config", lambda _cli: (address, config))
    monkeypatch.setattr(
        scope["subprocess"],
        "run",
        lambda *args, **kwargs: pytest.fail("unexpected mutation"),
    )

    with pytest.raises(ValueError, match="different handler"):
        MODULE["remove_route"]("tailscale")
