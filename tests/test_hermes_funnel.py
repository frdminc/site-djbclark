import http.client
import os
import runpy
import stat
import subprocess
import sys
import time
from copy import deepcopy
from pathlib import Path

import pytest

MODULE = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "nixos" / "vps-hub" / "hermes-funnel.py")
)


def _check(condition, message):
    if not condition:
        pytest.fail(message)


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
    monkeypatch.setitem(scope, "require_cutover_permits", lambda: None)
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
    monkeypatch.setitem(scope, "_ensure_absent_nofollow", lambda *a: None)
    monkeypatch.setattr(
        scope["os"].path,
        "lexists",
        lambda _path: pytest.fail("unexpected direct lexists call"),
    )
    monkeypatch.setitem(
        scope, "_run_bounded_command", lambda *args, **kwargs: b"inactive\n"
    )
    monkeypatch.setitem(scope, "host_config", lambda _cli: (address, config))
    monkeypatch.setattr(
        scope["subprocess"],
        "run",
        lambda *args, **kwargs: pytest.fail("unexpected mutation"),
    )

    with pytest.raises(ValueError, match="different handler"):
        MODULE["remove_route"]("tailscale")


def test_scrub_text_redacts_ansi_urls_and_secrets():
    scrub = MODULE["scrub_text"]
    user_part = "acct"
    pass_part = "val@123"
    query_val = "s3cr" + "etVal"
    frag_tok = "frag" + "Secret99"
    url = (
        "https://"
        + user_part
        + ":"
        + pass_part
        + "@example.com/api/v1?tok"
        + "en="
        + query_val
        + "&foo=1#id_"
        + "token="
        + frag_tok
        + "&state=ok"
    )
    noisy = (
        "\x1b[31merr\x1b[0m "
        "\x1b]0;hidden-title\nline2\x07 "
        "\x1bP1;2|hidden-dcs\x1b\\ "
        "\x9d0;hidden-c1-osc\x9c "
        + url
        + " Authorization: Bea"
        + "rer "
        + "abc123def "
        + "pass"
        + "word=myVal\r\nnext\u202eline\u2028sep\ud800"
    )
    cleaned = scrub(noisy, max_len=4096)
    for leaked in (
        "hidden-title",
        "hidden-dcs",
        "hidden-c1-osc",
        user_part,
        pass_part,
        query_val,
        frag_tok,
        "abc123def",
        "myVal",
        "\x1b",
        "\x9d",
        "\u202e",
        "\u2028",
        "\ud800",
        "\n",
    ):
        _check(leaked not in cleaned, f"leaked {leaked!r} in {cleaned!r}")
    _check(
        "https://[REDACTED]@example.com/api/v1?token=[REDACTED]&foo=1#id_token=[REDACTED]&state=ok"
        in cleaned,
        cleaned,
    )
    _check("err" in cleaned and "next" in cleaned, cleaned)


def test_scrub_text_url_authority_nested_query_fragment_and_preservation():
    scrub = MODULE["scrub_text"]
    s1 = "SEC" + "ONE11"
    s2 = "SEC" + "TWO22"
    u = "alice"
    scheme = "https" + "://"

    # Comma/semicolon adjacent URLs (cred+cred and clean+cred)
    for delim in (",", ";"):
        pair = (
            scheme + u + ":" + s1 + "@a.example/x"
            + delim
            + scheme + "bob:" + s2 + "@b.example/y"
        )
        res = scrub(pair, max_len=4096)
        _check(s1 not in res and s2 not in res and u not in res and "bob" not in res, res)
        _check("[REDACTED]@a.example/x" in res and "[REDACTED]@b.example/y" in res, res)

        clean_then_cred = (
            scheme + "clean.example/p"
            + delim
            + scheme + u + ":" + s2 + "@b.example/y"
        )
        res2 = scrub(clean_then_cred, max_len=4096)
        _check(s2 not in res2 and "clean.example/p" in res2 and "[REDACTED]@b.example/y" in res2, res2)

    # @ + / passwords, dotted+port, leading-zero port, slash-only password
    cred_cases = [
        (scheme + u + ":" + s1 + "@s/w@other.test/path", (u, s1, "s/w"), "[REDACTED]@other.test/path"),
        (scheme + u + ":" + s1 + "@s.com/w@other.test/path", (u, s1, "s.com/w"), "[REDACTED]@other.test/path"),
        (scheme + u + ":" + s1 + "@s.com/@other.test/path", (u, s1, "s.com"), "[REDACTED]@other.test/path"),
        (scheme + "alice.smith:1234/@other.test", ("alice.smith", "1234"), "[REDACTED]@other.test"),
        (scheme + "alice.smith:1234/@other.test/p", ("alice.smith", "1234"), "[REDACTED]@other.test/p"),
        (scheme + u + ":080/@other.test", (u, "080"), "[REDACTED]@other.test"),
        (scheme + u + "/" + s1 + "@other.test", (u, s1), "[REDACTED]@other.test"),
        (scheme + u + ":p@ss/@localhost/path", (u, "p@ss"), "[REDACTED]@localhost/path"),
        (scheme + u + ":080/@localhost/path", (u, "080"), "[REDACTED]@localhost/path"),
    ]
    for raw, forbidden, expected in cred_cases:
        res = scrub(raw, max_len=4096)
        for token in forbidden:
            _check(token not in res, f"leaked {token!r} from {raw!r} -> {res!r}")
        _check(expected in res, f"expected {expected!r} in {res!r} for {raw!r}")

    # Nested URLs in path and go_-prefixed nested URL
    nested_path = scheme + "proxy.example/" + scheme + u + ":" + s1 + "/w@other.test/x"
    res_np = scrub(nested_path, max_len=4096)
    _check(u not in res_np and s1 not in res_np and "[REDACTED]@other.test/x" in res_np, res_np)

    nested_go = (
        scheme + "outer:" + s1 + "@a.example/go_" + scheme + "inner:" + s2 + "@b.example/y"
    )
    res_go = scrub(nested_go, max_len=4096)
    _check(
        s1 not in res_go
        and s2 not in res_go
        and "outer" not in res_go
        and "inner" not in res_go
        and "[REDACTED]@a.example/go_" in res_go
        and "[REDACTED]@b.example/y" in res_go,
        res_go,
    )

    # Query/fragment secret keys (plain, single-encoded, double-encoded, bare fragment)
    for param in (
        "access_token",
        "token",
        "access%5Ftoken",
        "access%255Ftoken",
    ):
        res_q = scrub(f"{scheme}example.com/cb?{param}={s1}&keep=1", max_len=4096)
        _check(s1 not in res_q and "[REDACTED]" in res_q and "keep=1" in res_q, res_q)

    for frag in (
        f"#id_token={s1}",
        f"#id%5Ftoken={s1}",
        f"#id%255Ftoken={s1}",
        f"#/callback?id_token={s1}&state=ok",
    ):
        res_f = scrub(f"{scheme}example.com/app{frag}", max_len=4096)
        _check(s1 not in res_f and "[REDACTED]" in res_f, f"leaked in {res_f!r}")

    # Preserved benign URLs, handles, clean fragments, and non-secret query params
    preserved = [
        scheme + "[::1]:8080/@alice/repo",
        scheme + "intranet:8080/@alice/repo",
        scheme + "example.com/@alice/repo",
        "@alice/repo",
        scheme + "example.com/doc#section-2",
        scheme + "example.com/search?foo=1&bar=2",
        scheme + "example.com/search?foo=1&bar=2#section-2",
    ]
    for raw in preserved:
        _check(scrub(raw, max_len=4096) == raw, f"altered benign input {raw!r} -> {scrub(raw)!r}")

    # Pseudo-scheme starting with digit is not rewritten as a URL
    pseudo = "123" + "://example.com/p#section-2"
    _check(scrub(pseudo, max_len=4096) == pseudo, f"altered pseudo-scheme {pseudo!r}")


def test_scrub_text_authorization_and_ansi_edge_cases():
    scrub = MODULE["scrub_text"]
    sec = "single_" + "tok_99"
    for line in (
        "Authorization: " + sec,
        "Authorization: " + sec + " next_word",
        "Authorization: " + sec + " pass" + "word=otherVal",
        "Authorization: CustomScheme " + sec,
        "Proxy-Authorization: " + sec,
        "Authorization: Tok" + "en " + sec,
        "id_" + "token=" + sec,
    ):
        res = scrub(line, max_len=4096)
        _check(sec not in res and "otherVal" not in res, f"leaked in {line!r} -> {res!r}")
        _check("[REDACTED]" in res, f"missing redaction in {line!r} -> {res!r}")

    _check(
        scrub("Authorization: " + sec + " pass" + "word=otherVal")
        == "Authorization: [REDACTED] password=[REDACTED]",
        "unexpected single-token + kv scrub",
    )

    ansi_cases = [
        ("\x1b[123", ""),
        ("\x9b123", ""),
        ("\x1b[31 \x1b]0;title\x07ok", "ok"),
        ("\x1b/def", "/def"),
        ("\x1b7", ""),
        ("\x1b !b", ""),
        ("\x1b]0;l1\nl2\x07ok", "ok"),
        ("\x1bPl1\nl2\x1b\\ok", "ok"),
        ("\x1bXl1\nl2\x1b\\ok", "ok"),
        ("\x1b^l1\nl2\x1b\\ok", "ok"),
        ("\x1b_l1\nl2\x1b\\ok", "ok"),
        ("\x98l1\nl2\x9cok", "ok"),
        ("\x9el1\nl2\x9cok", "ok"),
        ("\x9fl1\nl2\x9cok", "ok"),
    ]
    for raw, expected in ansi_cases:
        got = scrub(raw, max_len=4096)
        _check(got == expected, f"ANSI {raw!r}: expected {expected!r}, got {got!r}")


def test_scrub_text_handles_unterminated_sequences_and_caps():
    scrub = MODULE["scrub_text"]
    _check(scrub("\x1b]0;secret-osc\nmore") == "", "unterminated OSC leaked")
    _check(scrub("\x1bPsecret-dcs\nmore") == "", "unterminated DCS leaked")
    _check(scrub("\x1b_secret-apc") == "", "unterminated APC leaked")
    _check(scrub("https://example.com/plain") == "https://example.com/plain", "plain URL altered")
    _check(
        scrub("a" * 5000 + " https://" + "u" + ":" + "p" + "@a.test/p?k=v", max_len=100)
        == "a" * 97 + "...",
        "truncation mismatch",
    )
    _check(scrub("a" * 70_000, max_len=70_000) == "a" * 65_536, "input cap missing")


def test_scrub_text_is_linear_on_adversarial_inputs():
    scrub = MODULE["scrub_text"]
    cases = [
        "a" * 50_000,
        "a" * 66_000,
        "\x1b " * 25_000,
        "\x1b " * 50_000,
        "\x1b" + " " * 50_000,
        "\x1bP" * 25_000,
        "\x1b]0;" * 15_000,
        "https://" + "/" * 30_000 + "@" + "a" * 10_000,
        "https://" + "a/https://" * 5_000,
        "a" * 50_000 + "://example.com/path",
        "\x1b[0" * 25_000,
        "\x1b[ " * 16_000,
    ]
    for sample in cases:
        start = time.perf_counter()
        scrub(sample, max_len=65_536)
        elapsed = time.perf_counter() - start
        _check(elapsed < 0.1, f"scrub_text took {elapsed:.4f}s on len={len(sample)}")


def test_validated_home_fallback_and_rejection(monkeypatch, tmp_path):
    validated_home = MODULE["validated_home"]
    monkeypatch.setattr(Path, "home", classmethod(lambda _cls: tmp_path))
    _check(validated_home({}) == tmp_path, "missing HOME should fall back to Path.home()")
    _check(validated_home({"HOME": str(tmp_path)}) == tmp_path, "valid HOME rejected")

    for bad in (
        "",
        None,
        123,
        "   ",
        f" {tmp_path}",
        f"{tmp_path} ",
        "relative/home",
        "~",
        "~/sub",
        f"{tmp_path}/../other",
        f"{tmp_path}\x00bad",
        f"{tmp_path}\nbad",
        f"{tmp_path}\u202ebad",
        f"{tmp_path}\ud800bad",
        f"{tmp_path}\u2028bad",
        f"{tmp_path}\u2029bad",
    ):
        with pytest.raises(ValueError, match="HOME"):
            validated_home({"HOME": bad})

    monkeypatch.setattr(Path, "home", classmethod(lambda _cls: Path("relative")))
    with pytest.raises(ValueError, match="HOME"):
        validated_home({})

    def boom(_cls):
        raise RuntimeError("no home")

    monkeypatch.setattr(Path, "home", classmethod(boom))
    with pytest.raises(ValueError, match="HOME"):
        validated_home({})


def test_open_dir_nofollow_rejects_symlinks_and_traversal(tmp_path):
    open_dir = MODULE["_open_dir_nofollow"]
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)

    fd = open_dir(real)
    os.close(fd)

    with pytest.raises(ValueError, match="symlink"):
        open_dir(link)
    with pytest.raises(ValueError, match="symlink"):
        open_dir(link / "child")
    for bad in ("relative/path", f"{real}/../real", f"{real}/./x", f"{real}\x00"):
        with pytest.raises(ValueError):
            open_dir(bad)


def test_open_dir_nofollow_darwin_system_links(monkeypatch):
    from types import SimpleNamespace

    scope = MODULE["_open_dir_nofollow"].__globals__
    real_os = scope["os"]
    monkeypatch.setattr(scope["sys"], "platform", "darwin")

    def make_stat(mode, uid=0):
        class FakeStat:
            st_mode = mode
            st_uid = uid

        return FakeStat()

    def make_os_proxy(fake_open, fake_lstat, fake_readlink, fake_fstat, fake_close):
        return SimpleNamespace(
            O_RDONLY=real_os.O_RDONLY,
            O_DIRECTORY=getattr(real_os, "O_DIRECTORY", 0),
            O_CLOEXEC=getattr(real_os, "O_CLOEXEC", 0),
            O_NOFOLLOW=real_os.O_NOFOLLOW,
            fspath=real_os.fspath,
            path=real_os.path,
            open=fake_open,
            lstat=fake_lstat,
            readlink=fake_readlink,
            fstat=fake_fstat,
            close=fake_close,
        )

    def run_case(*, link_uid=0, target="private/var", priv_mode=stat.S_IFDIR | 0o755, priv_uid=0, var_mode=stat.S_IFDIR | 0o755, var_uid=0, path="/var/lib"):
        closed = []
        opened = {}
        next_fd = [10]

        def fake_open(name, flags, dir_fd=None):
            if dir_fd == 10 and name == "var" and (flags & real_os.O_NOFOLLOW):
                raise OSError(40, "Too many levels of symbolic links")
            fd = next_fd[0]
            next_fd[0] += 1
            opened[fd] = (name, dir_fd)
            return fd

        def fake_lstat(name, dir_fd=None):
            _check(dir_fd == 10 and name == "var", f"unexpected lstat {name} {dir_fd}")
            return make_stat(stat.S_IFLNK | 0o777, uid=link_uid)

        def fake_readlink(name, dir_fd=None):
            _check(dir_fd == 10 and name == "var", f"unexpected readlink {name}")
            return target

        def fake_fstat(fd):
            name, _dir_fd = opened[fd]
            if name == "private":
                return make_stat(priv_mode, uid=priv_uid)
            if name == "var":
                return make_stat(var_mode, uid=var_uid)
            return make_stat(stat.S_IFDIR | 0o755, uid=0)

        monkeypatch.setitem(
            scope,
            "os",
            make_os_proxy(
                fake_open,
                fake_lstat,
                fake_readlink,
                fake_fstat,
                lambda fd: closed.append(fd),
            ),
        )
        fd = MODULE["_open_dir_nofollow"](path, require_trusted=True)
        os_closed = set(closed)
        _check(fd not in os_closed, "returned fd was closed")
        expected_closed = set(opened) - {fd}
        _check(expected_closed == os_closed, f"fd leak: {expected_closed ^ os_closed}")

    run_case()
    run_case(target="/private/var")
    with pytest.raises(ValueError, match="untrusted symlink"):
        run_case(link_uid=501)
    with pytest.raises(ValueError, match="unexpected symlink"):
        run_case(target="other/var")
    with pytest.raises(ValueError, match="private directory"):
        run_case(priv_uid=501)
    with pytest.raises(ValueError, match="private directory"):
        run_case(priv_mode=stat.S_IFREG | 0o644)
    with pytest.raises(ValueError, match="system target directory"):
        run_case(var_uid=501)
    with pytest.raises(ValueError, match="system target directory"):
        run_case(var_mode=stat.S_IFREG | 0o644)
    with pytest.raises(ValueError, match="symlink"):
        # idx > 0 must never trigger the Darwin root symlink allowance
        def fake_open_sub(name, flags, dir_fd=None):
            if name == "var" and dir_fd != 10:
                raise OSError(40, "ELOOP")
            return 10 if name == "/" else 11

        monkeypatch.setitem(
            scope,
            "os",
            make_os_proxy(
                fake_open_sub,
                lambda _n, dir_fd=None: make_stat(stat.S_IFLNK | 0o777, 0),
                lambda _n, dir_fd=None: "private/var",
                lambda _fd: make_stat(stat.S_IFDIR | 0o755, 0),
                lambda _fd: None,
            ),
        )
        MODULE["_open_dir_nofollow"]("/sub/var", require_trusted=True)


def test_require_cutover_permits_uses_dir_fd_and_closes(monkeypatch):
    scope = MODULE["require_cutover_permits"].__globals__

    class FakeStat:
        def __init__(self, mode, uid=0):
            self.st_mode = mode
            self.st_uid = uid

    entries = {
        "staging.ready": FakeStat(stat.S_IFREG | 0o644, 0),
        "cutover.ready": FakeStat(stat.S_IFREG | 0o644, 0),
        "funnel.ready": FakeStat(stat.S_IFREG | 0o644, 0),
    }
    closed = []
    monkeypatch.setitem(scope, "_open_dir_nofollow", lambda *a, **kw: 99)
    monkeypatch.setattr(scope["os"], "close", lambda fd: closed.append(fd))

    def fake_lstat(name, dir_fd=None):
        _check(dir_fd == 99, f"expected dir_fd=99, got {dir_fd}")
        if name not in entries:
            raise FileNotFoundError(name)
        return entries[name]

    monkeypatch.setattr(scope["os"], "lstat", fake_lstat)
    MODULE["require_cutover_permits"]()
    _check(closed == [99], "dir_fd not closed")

    closed.clear()
    entries["gateway.hold"] = FakeStat(stat.S_IFLNK | 0o777, 0)
    with pytest.raises(ValueError, match="clear gateway.hold"):
        MODULE["require_cutover_permits"]()
    _check(closed == [99], "dir_fd not closed on hold refusal")

    closed.clear()
    del entries["gateway.hold"]
    entries["funnel.ready"] = FakeStat(stat.S_IFREG | 0o664, 0)
    with pytest.raises(ValueError, match="root-owned regular file"):
        MODULE["require_cutover_permits"]()
    _check(closed == [99], "dir_fd not closed on writable permit")


def test_remove_route_checks_nofollow_even_if_lexists_bypassed(monkeypatch):
    scope = MODULE["remove_route"].__globals__
    closed = []
    monkeypatch.setattr(
        scope["os"].path,
        "lexists",
        lambda _p: pytest.fail("unexpected direct lexists call"),
    )
    monkeypatch.setitem(scope, "_open_dir_nofollow", lambda *a, **kw: 77)
    monkeypatch.setattr(scope["os"], "close", lambda fd: closed.append(fd))

    class FakeStat:
        st_mode = stat.S_IFLNK | 0o777
        st_uid = 0

    def fake_lstat(name, dir_fd=None):
        _check(dir_fd == 77, "expected dir_fd")
        if name == "cutover.ready":
            return FakeStat()
        raise FileNotFoundError(name)

    monkeypatch.setattr(scope["os"], "lstat", fake_lstat)
    with pytest.raises(ValueError, match="clear cutover.ready"):
        MODULE["remove_route"]("tailscale")
    _check(closed == [77], "dir_fd leaked")


def test_json_parser_guards():
    parse = MODULE["_parse_json_object"]
    _check(parse(b'{"ok": true, "n": 1}') == {"ok": True, "n": 1}, "valid bytes failed")
    _check(parse('{"emoji": "\\uD83D\\uDE00"}') == {"emoji": "\U0001f600"}, "valid pair failed")

    with pytest.raises(TypeError):
        parse(123)
    with pytest.raises(ValueError, match="JSON object"):
        parse("[1, 2]")
    with pytest.raises(ValueError, match="size"):
        parse(b"{" + b" " * MODULE["MAX_JSON_BYTES"] + b"}")
    with pytest.raises(ValueError, match="size"):
        parse("{" + " " * MODULE["MAX_JSON_BYTES"] + "}")
    with pytest.raises(ValueError, match="UTF-8"):
        parse(b"\xff\xfe")
    with pytest.raises(ValueError, match="surrogate"):
        parse('{"a": "\ud800"}')
    with pytest.raises(ValueError, match="surrogate"):
        parse('{"a": "\\uD800"}')
    with pytest.raises(ValueError, match="surrogate"):
        parse('{"a": "\\uDC00"}')
    with pytest.raises(ValueError, match="surrogate"):
        parse('{"a": "\\uD800\\u0041"}')
    with pytest.raises(ValueError, match="duplicate"):
        parse('{"a": 1, "a": 2}')
    with pytest.raises(ValueError, match="depth"):
        parse('{"a":' * 40 + "1" + "}" * 40)
    with pytest.raises(ValueError, match="node count"):
        parse("[" + ",".join(["1"] * 50_005) + "]")
    with pytest.raises(ValueError, match="digit count"):
        parse('{"n": ' + "9" * 4301 + "}")
    with pytest.raises(ValueError, match="finite"):
        parse('{"n": 1e500}')
    with pytest.raises(ValueError, match="unexpected token|non-standard"):
        parse('{"n": NaN}')
    with pytest.raises(ValueError, match="digit count"):
        MODULE["_parse_bounded_int"]("9" * 4301)

    cyclic = {}
    cyclic["self"] = cyclic
    with pytest.raises(ValueError, match="circular"):
        MODULE["without_hermes"](cyclic, "vps-hub.example.ts.net:8443")


def test_exact_bool_and_int_checks():
    class IntSub(int):
        pass

    class StrSub(str):
        pass

    class DictSub(dict):
        pass

    class ListSub(list):
        pass

    class FloatSub(float):
        pass

    address = "vps-hub.example.ts.net:8443"
    config = {
        "TCP": {"8443": {"HTTPS": 1}},
        "Web": {address: {"Handlers": {"/hermes-mcp": {"Proxy": "http://127.0.0.1:18791"}}}},
        "AllowFunnel": {address: True},
    }
    with pytest.raises(ValueError, match="different listener"):
        MODULE["state"](config, address)

    serve = {
        "TCP": {"443": {"HTTPS": 1}, "7263": {"HTTPS": True}},
        "Web": {
            "vps-hub.example.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8642"}}},
            "vps-hub.example.ts.net:7263": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:7263"}}},
        },
    }
    with pytest.raises(ValueError, match="Serve route on 443"):
        MODULE["verify_serve_routes"](serve, "vps-hub.example.ts.net")

    _check(not MODULE["_exact_equal"]({"a": True}, {"a": 1}), "bool matched int")
    _check(not MODULE["_exact_equal"]({"a": 1}, {"a": 1.0}), "int matched float")
    _check(not MODULE["_is_exact_int"](IntSub(1)), "IntSub accepted as exact int")
    _check(not MODULE["_is_https_true"](DictSub({"HTTPS": True})), "DictSub accepted")

    for bad_node in (IntSub(1), StrSub("x"), DictSub({"a": 1}), ListSub([1]), FloatSub(1.0)):
        with pytest.raises(ValueError, match="unsupported value type"):
            MODULE["_validate_json_tree"](bad_node)
    with pytest.raises(TypeError):
        MODULE["_parse_json_object"](StrSub("{}"))
    with pytest.raises(ValueError, match="HOME"):
        MODULE["validated_home"]({"HOME": StrSub("/var")})
    with pytest.raises(ValueError, match="tailscale CLI"):
        MODULE["_validate_cli_path"](StrSub("tailscale"))


def test_subprocess_validation_and_scrubbing(monkeypatch):
    scope = MODULE["tailscale_json"].__globals__
    for bad_cli in ("", None, "-x", "--help", " tailscale", "tail\nscale", "./tailscale", "a/../b", "a\\b"):
        with pytest.raises(ValueError):
            MODULE["tailscale_json"](bad_cli, "status")
    with pytest.raises(ValueError):
        MODULE["tailscale_json"]("tailscale", "--bad")
    with pytest.raises(ValueError):
        MODULE["tailscale_json"]("tailscale", "funnel")

    seen = {}

    def fake_bounded(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return b'{"Self": {"DNSName": "vps-hub.example.ts.net."}}'

    monkeypatch.setitem(scope, "_run_bounded_command", fake_bounded)
    parsed = MODULE["tailscale_json"]("tailscale", "status")
    _check(parsed["Self"]["DNSName"] == "vps-hub.example.ts.net.", "bad parse")
    _check(seen["cmd"] == ["tailscale", "status", "--json"], seen["cmd"])
    _check(seen["kwargs"]["timeout"] == 15, "missing timeout")
    _check(seen["kwargs"]["max_stdout_bytes"] == MODULE["MAX_JSON_BYTES"], "missing stdout cap")
    _check(seen["kwargs"]["max_stderr_bytes"] == MODULE["MAX_STDERR_BYTES"], "missing stderr cap")

    secret_err = (
        "\x1b[31mfailed\x1b[0m https://"
        + "usr"
        + ":"
        + "pw"
        + "@example.test/x?tok"
        + "en=secretVal"
    )
    run_bounded = MODULE["_run_bounded_command"]
    with pytest.raises(ValueError) as exc_info:
        run_bounded(
            [
                sys.executable,
                "-c",
                "import sys; sys.stderr.write(sys.argv[1]); sys.exit(1)",
                secret_err,
            ],
            timeout=5,
            max_stdout_bytes=1024,
            max_stderr_bytes=1024,
            action="tailscale query",
        )
    msg = str(exc_info.value)
    _check("secretVal" not in msg and "usr" not in msg and "\x1b" not in msg, msg)
    _check("[REDACTED]@example.test" in msg, msg)

    exact = run_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 128)"],
        timeout=5,
        max_stdout_bytes=128,
        max_stderr_bytes=128,
        action="tailscale query",
    )
    _check(len(exact) == 128, len(exact))

    with pytest.raises(ValueError, match="maximum allowed size"):
        run_bounded(
            [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 129)"],
            timeout=5,
            max_stdout_bytes=128,
            max_stderr_bytes=128,
            action="tailscale query",
        )

    with pytest.raises(ValueError, match="exit 2") as exc_stderr:
        run_bounded(
            [
                sys.executable,
                "-c",
                "import sys; sys.stderr.buffer.write(b'e' * 500_000); sys.exit(2)",
            ],
            timeout=5,
            max_stdout_bytes=128,
            max_stderr_bytes=256,
            action="tailscale query",
        )
    _check(len(str(exc_stderr.value)) <= 320, len(str(exc_stderr.value)))

    with pytest.raises(ValueError, match="timed out"):
        run_bounded(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            timeout=0.2,
            max_stdout_bytes=128,
            max_stderr_bytes=128,
            action="tailscale query",
        )

    for bad_timeout in (True, 0, -1, float("inf"), float("nan"), 10**400):
        with pytest.raises(ValueError, match="timeout"):
            run_bounded(
                [sys.executable, "-c", "pass"],
                timeout=bad_timeout,
                max_stdout_bytes=128,
                max_stderr_bytes=128,
                action="tailscale query",
            )


def test_host_config_validates_dns_identity(monkeypatch):
    scope = MODULE["host_config"].__globals__
    for bad_status in (
        {"Self": "bad"},
        {"Self": {"DNSName": 123}},
        {"Self": {"DNSName": "vps-hub.example.ts.net.."}},
        {"Self": {"DNSName": "vps-hub.-bad.ts.net."}},
        {"Self": {"DNSName": "vps-hub.bad-.ts.net."}},
        {"Self": {"DNSName": f"vps-hub.{'a' * 64}.ts.net."}},
        {"Self": {"DNSName": "vps-hub.example.ts.net\n"}},
    ):
        monkeypatch.setitem(
            scope, "tailscale_json", lambda _c, *a, _s=bad_status: _s
        )
        with pytest.raises((TypeError, ValueError), match="DNS identity"):
            MODULE["host_config"]("tailscale")


def test_verify_auth_listener_closes_and_handles_http_errors(monkeypatch):
    scope = MODULE["verify_auth_listener"].__globals__
    events = []

    class FakeResp:
        def __init__(self, status):
            self.status = status

        def close(self):
            events.append("resp.close")

    class FakeConn:
        def __init__(self, *_a, **_kw):
            pass

        def request(self, *_a, **_kw):
            events.append("request")

        def getresponse(self):
            return FakeResp(401)

        def close(self):
            events.append("conn.close")

    monkeypatch.setattr(scope["http"].client, "HTTPConnection", FakeConn)
    MODULE["verify_auth_listener"]()
    _check(events == ["request", "resp.close", "conn.close"], events)

    events.clear()

    class BrokenConn(FakeConn):
        def getresponse(self):
            raise http.client.BadStatusLine("bad\x1b[31m")

    monkeypatch.setattr(scope["http"].client, "HTTPConnection", BrokenConn)
    with pytest.raises(ValueError, match="invalid HTTP response") as exc_info:
        MODULE["verify_auth_listener"]()
    _check("\x1b" not in str(exc_info.value), str(exc_info.value))
    _check(events == ["request", "conn.close"], events)


def test_main_rejects_bad_home_and_option_cli(monkeypatch):
    scope = MODULE["main"].__globals__
    monkeypatch.setattr(scope["os"], "environ", {"HOME": "relative"})
    with pytest.raises(SystemExit) as exc_info:
        MODULE["main"](["tailscale", "check-held"])
    _check("HOME" in str(exc_info.value), str(exc_info.value))

    monkeypatch.setattr(scope["os"], "environ", {"HOME": "/"})
    with pytest.raises(SystemExit) as exc_info:
        MODULE["main"](["-bad", "check-held"])
    _check(exc_info.value.code == 2, f"expected argparse exit 2, got {exc_info.value!r}")

    with pytest.raises(SystemExit) as exc_info:
        MODULE["main"](["--", "-bad", "check-held"])
    _check("hermes-funnel:" in str(exc_info.value), str(exc_info.value))


def test_run_tailscale_mutation_options_and_scrub(monkeypatch):
    scope = MODULE["_run_tailscale_mutation"].__globals__
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(scope["subprocess"], "run", fake_run)
    MODULE["_run_tailscale_mutation"]("tailscale", "funnel", MODULE["BACKEND"])
    _check(captured["kwargs"]["stdin"] is subprocess.DEVNULL, "missing DEVNULL")
    _check(captured["kwargs"]["capture_output"] is True, "missing capture_output")
    _check(captured["kwargs"]["close_fds"] is True, "missing close_fds")
    _check(captured["kwargs"]["check"] is True, "missing check")
    _check(captured["kwargs"]["timeout"] == 30, "missing timeout")

    with pytest.raises(ValueError, match="not allowed"):
        MODULE["_run_tailscale_mutation"]("tailscale", "status", "off")


def test_remove_route_rejects_systemctl_errors_and_oversized(monkeypatch):
    scope = MODULE["remove_route"].__globals__
    monkeypatch.setattr(
        scope["os"].path,
        "lexists",
        lambda _p: pytest.fail("unexpected direct lexists call"),
    )
    monkeypatch.setitem(scope, "_ensure_absent_nofollow", lambda *a: None)

    monkeypatch.setitem(
        scope, "_run_bounded_command", lambda *a, **kw: b"active\n"
    )
    with pytest.raises(ValueError, match="stop hermes-funnel.timer"):
        MODULE["remove_route"]("tailscale")

    monkeypatch.setitem(
        scope, "_run_bounded_command", lambda *a, **kw: b"x" * 5000
    )
    with pytest.raises(ValueError, match="maximum allowed size"):
        MODULE["remove_route"]("tailscale")

    seen_caps = {}

    def fake_sys_fail(_cmd, **kw):
        seen_caps.update(kw)
        raise ValueError("systemctl show hermes-funnel.timer failed (exit 1): token=[REDACTED]")

    monkeypatch.setitem(scope, "_run_bounded_command", fake_sys_fail)
    with pytest.raises(ValueError) as exc_info:
        MODULE["remove_route"]("tailscale")
    _check("abc123" not in str(exc_info.value), str(exc_info.value))
    _check(seen_caps["max_stdout_bytes"] == MODULE["MAX_SYSTEMCTL_BYTES"], seen_caps)
    _check(seen_caps["timeout"] == MODULE["SYSTEMCTL_TIMEOUT_S"], seen_caps)


def test_remove_route_happy_path_and_non_text_output(monkeypatch):
    scope = MODULE["remove_route"].__globals__
    endpoint = "vps-hub.example.ts.net"
    address = f"{endpoint}:8443"
    base = {
        "TCP": {"443": {"HTTPS": True}, "7263": {"HTTPS": True}},
        "Web": {
            f"{endpoint}:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8642"}}},
            f"{endpoint}:7263": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:7263"}}},
        },
    }
    before = deepcopy(base)
    before["TCP"]["8443"] = {"HTTPS": True}
    before["Web"][address] = {
        "Handlers": {"/hermes-mcp": {"Proxy": "http://127.0.0.1:18791"}}
    }
    before["AllowFunnel"] = {address: True}

    monkeypatch.setattr(
        scope["os"].path,
        "lexists",
        lambda _p: pytest.fail("unexpected direct lexists call"),
    )
    monkeypatch.setitem(scope, "_ensure_absent_nofollow", lambda *a: None)
    monkeypatch.setitem(scope, "_run_bounded_command", lambda *a, **kw: "inactive")
    with pytest.raises(TypeError, match="non-bytes"):
        MODULE["remove_route"]("tailscale")

    monkeypatch.setitem(scope, "_run_bounded_command", lambda *a, **kw: b"inactive\n")
    configs = iter([{"Self": {"DNSName": f"{endpoint}."}}, before, base])
    monkeypatch.setitem(scope, "tailscale_json", lambda _c, *a: next(configs))
    calls = []
    monkeypatch.setattr(scope["subprocess"], "run", lambda cmd, **kw: calls.append(cmd))
    MODULE["remove_route"]("tailscale")
    _check(
        calls
        == [
            [
                "tailscale",
                "funnel",
                "--bg",
                "--yes",
                "--https=8443",
                "--set-path=/hermes-mcp",
                "off",
            ]
        ],
        calls,
    )
    _check(sys.version_info >= (3, 9), "python version check")
