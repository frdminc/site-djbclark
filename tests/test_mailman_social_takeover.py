"""COD-139: which social accounts a provider-verified takeover removes.

Django and allauth are not installed in the test environment, so they are
replaced by small fakes. The real flows are exercised by
tests/mailman_social_takeover_integration.py.
"""
import contextlib
import importlib.util
import sys
import types
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "nixos/vps-hub/mailman/social-login/maynardchess_social.py"
NIX = ROOT / "nixos/vps-hub/mailman.nix"


class Rows(list):
    def filter(self, **query):
        def match(row, key, value):
            if key.endswith("__iexact"):
                return getattr(row, key[: -len("__iexact")]).lower() == value.lower()
            return getattr(row, key) == value

        found = Rows(r for r in self if all(match(r, k, v) for k, v in query.items()))
        found.table = getattr(self, "table", self)
        return found

    def exists(self):
        return bool(self)

    def values_list(self, field, flat):
        return [getattr(r, field) for r in self]

    def delete(self):
        for row in list(self):
            self.table.remove(row)


def run(addresses, usable_password=False, authenticated_email="a@example.org"):
    user = mock.Mock(pk=7)
    user.has_usable_password.return_value = usable_password
    rows = Rows(
        types.SimpleNamespace(user=user, email=email, verified=verified, save=mock.Mock())
        for email, verified in addresses
    )
    socials = Rows([types.SimpleNamespace(pk=3, user=user)])
    signals = types.SimpleNamespace(email_confirmed=mock.Mock(), pre=mock.Mock())
    fakes = {
        "allauth": {},
        "allauth.account": {},
        "allauth.account.models": {"EmailAddress": types.SimpleNamespace(objects=rows)},
        "allauth.account.signals": {"email_confirmed": signals.email_confirmed},
        "allauth.socialaccount": {},
        "allauth.socialaccount.models": {
            "SocialAccount": types.SimpleNamespace(objects=socials)},
        "allauth.socialaccount.signals": {"pre_social_login": signals.pre},
        "django": {},
        "django.db": {"transaction": types.SimpleNamespace(atomic=contextlib.nullcontext)},
    }
    modules = {}
    for name, attributes in fakes.items():
        modules[name] = types.ModuleType(name)
        modules[name].__dict__.update(attributes)
    with mock.patch.dict(sys.modules, modules), mock.patch.object(sys, "dont_write_bytecode", True):
        spec = importlib.util.spec_from_file_location("maynardchess_social", MODULE)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        sociallogin = types.SimpleNamespace(
            user=user, _did_authenticate_by_email=authenticated_email)
        with mock.patch.object(module, "logger") as logger:
            module.verify_local_email(None, None, sociallogin)
    return types.SimpleNamespace(
        user=user, rows=rows, socials=socials, logger=logger,
        confirmed=signals.email_confirmed.send)


def test_never_verified_user_loses_earlier_social_accounts():
    r = run([("A@example.org", False)])
    assert r.socials == []
    assert r.rows[0].verified
    r.user.set_unusable_password.assert_called_once_with()
    assert r.logger.warning.call_args.args[1:] == (7, "3")
    r.confirmed.assert_called_once()


def test_user_with_a_verified_address_is_left_alone():
    r = run([("b@example.org", True), ("a@example.org", False)], usable_password=True)
    assert len(r.socials) == 1
    assert not r.rows[1].verified
    r.user.set_unusable_password.assert_not_called()
    r.confirmed.assert_not_called()
    r.logger.warning.assert_not_called()


def test_already_verified_or_unmatched_login_changes_nothing():
    for kwargs in (
        {"addresses": [("a@example.org", True)]},
        {"addresses": [("a@example.org", False)], "authenticated_email": None},
    ):
        r = run(usable_password=True, **kwargs)
        assert len(r.socials) == 1
        r.user.set_unusable_password.assert_not_called()
        r.confirmed.assert_not_called()


def test_web_settings_load_and_connect_the_module():
    nix = NIX.read_text()
    assert '_mc_sys.path.insert(0, "${./mailman/social-login}")' in nix
    assert "import maynardchess_social as _mc_social" in nix
    assert "_mc_social.connect()" in nix
    assert ('    SOCIALACCOUNT_ADAPTER = '
            '"maynardchess_social_adapter.SocialAccountAdapter"\n') in nix
    assert (MODULE.parent / "maynardchess_social_adapter.py").is_file()
    assert 'LOGGING["loggers"]["maynardchess_social"]' in nix
    assert '"handlers": ["console", "file"]' not in nix
    assert 'if h in LOGGING.get("handlers", {})' in nix


def test_logging_uses_only_available_handlers(caplog=None):
    import logging.config
    import textwrap

    nix = NIX.read_text()
    start = nix.index("    _mc_log_handlers = [")
    end = nix.index("  '';", start)
    code = compile(textwrap.dedent(nix[start:end]), str(NIX), "exec")
    console = {"class": "logging.StreamHandler"}
    for handlers, expected in [
        ({"console": console}, ["console"]),
        ({"console": console, "file": console}, ["console", "file"]),
        ({}, ["maynardchess_social_console"]),
    ]:
        ns = {"LOGGING": {"version": 1, "disable_existing_loggers": False,
                          "handlers": dict(handlers), "loggers": {}}}
        exec(code, ns)
        assert ns["LOGGING"]["loggers"]["maynardchess_social"]["handlers"] == expected
        logging.config.dictConfig(ns["LOGGING"])
