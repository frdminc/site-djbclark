"""Tests for skills/bottom-config/scripts/validate.py."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import sys
import time
import types
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

SCRIPT_PATH = (
    Path(__file__).resolve().parent.parent
    / "skills"
    / "bottom-config"
    / "scripts"
    / "validate.py"
)


def _j(*parts: str) -> str:
    """Assemble synthetic test strings across multiple arguments."""
    return "".join(parts)


class _FakeSchemaError(Exception):
    pass


class _FakeValidationError:
    def __init__(
        self,
        message: str,
        *,
        validator: str = "type",
        instance: Any = None,
        schema: Any = None,
        absolute_path: tuple[Any, ...] = (),
        schema_path: tuple[Any, ...] = (),
        context: list[_FakeValidationError] | None = None,
    ) -> None:
        self.message = message
        self.validator = validator
        self.instance = instance
        self.schema = schema if schema is not None else {}
        self.absolute_path = list(absolute_path)
        self.schema_path = list(schema_path)
        self.context = list(context) if context else []


class _FakeValidator:
    def __init__(self, schema: Any) -> None:
        if type(schema) is not dict and type(schema) is not bool:
            raise _FakeSchemaError("schema must be dict or bool")
        self.schema = schema

    def _validate(
        self,
        inst: Any,
        sch: Any,
        path: tuple[Any, ...],
        spath: tuple[Any, ...],
    ) -> list[_FakeValidationError]:
        if type(sch) is bool:
            return [] if sch else [_FakeValidationError("False schema", absolute_path=path, schema_path=spath)]
        if type(sch) is not dict:
            raise _FakeSchemaError("invalid subschema")
        errs: list[_FakeValidationError] = []
        expected_type = sch.get("type")
        if expected_type == "object" and type(inst) is not dict:
            return [_FakeValidationError(f"{inst!r} is not of type 'object'", validator="type", instance=inst, schema=sch, absolute_path=path, schema_path=spath + ("type",))]
        if expected_type == "boolean" and type(inst) is not bool:
            return [_FakeValidationError(f"{inst!r} is not of type 'boolean'", validator="type", instance=inst, schema=sch, absolute_path=path, schema_path=spath + ("type",))]
        if expected_type == "integer" and type(inst) is not int:
            return [_FakeValidationError(f"{inst!r} is not of type 'integer'", validator="type", instance=inst, schema=sch, absolute_path=path, schema_path=spath + ("type",))]
        if expected_type == "string" and type(inst) is not str:
            return [_FakeValidationError(f"{inst!r} is not of type 'string'", validator="type", instance=inst, schema=sch, absolute_path=path, schema_path=spath + ("type",))]
        if "anyOf" in sch and type(sch["anyOf"]) is list:
            branch_errs: list[_FakeValidationError] = []
            matched = False
            for idx, sub in enumerate(sch["anyOf"]):
                sub_errs = self._validate(inst, sub, path, (idx,))
                if not sub_errs:
                    matched = True
                    break
                branch_errs.extend(sub_errs)
            if not matched:
                errs.append(
                    _FakeValidationError(
                        f"{inst!r} is not valid under any of the given schemas",
                        validator="anyOf",
                        instance=inst,
                        schema=sch,
                        absolute_path=path,
                        schema_path=spath + ("anyOf",),
                        context=branch_errs,
                    )
                )
        if type(inst) is dict:
            props = sch.get("properties") if type(sch.get("properties")) is dict else {}
            if sch.get("additionalProperties") is False:
                extras = [k for k in inst if k not in props]
                if extras:
                    errs.append(
                        _FakeValidationError(
                            f"Additional properties are not allowed ({extras!r} unexpected)",
                            validator="additionalProperties",
                            instance=inst,
                            schema=sch,
                            absolute_path=path,
                            schema_path=spath + ("additionalProperties",),
                        )
                    )
            for k, sub in props.items():
                if k in inst:
                    errs.extend(self._validate(inst[k], sub, path + (k,), spath + ("properties", k)))
        return errs

    def iter_errors(self, instance: Any) -> list[_FakeValidationError]:
        return self._validate(instance, self.schema, (), ())


def _install_fake_jsonschema_if_missing() -> None:
    if importlib.util.find_spec("jsonschema") is not None:
        return
    pkg = types.ModuleType("jsonschema")
    exc_mod = types.ModuleType("jsonschema.exceptions")
    val_mod = types.ModuleType("jsonschema.validators")
    exc_mod.__dict__["SchemaError"] = _FakeSchemaError
    val_mod.__dict__["validator_for"] = lambda _schema: _FakeValidator
    pkg.__dict__["exceptions"] = exc_mod
    pkg.__dict__["validators"] = val_mod
    sys.modules["jsonschema"] = pkg
    sys.modules["jsonschema.exceptions"] = exc_mod
    sys.modules["jsonschema.validators"] = val_mod


def _load_module() -> Any:
    _install_fake_jsonschema_if_missing()
    spec = importlib.util.spec_from_file_location("bottom_config_validate", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["bottom_config_validate"] = mod
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


class _SubStr(str):
    pass


# --- Static hygiene ---


def test_python39_syntax_and_zero_prod_assert() -> None:
    src = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, feature_version=(3, 9))
    assert not any(isinstance(n, ast.Assert) for n in ast.walk(tree))
    assert _j("shell", "=True") not in src
    assert _j("filter=", '"data"') not in src
    assert _j("type:", " ignore") not in src
    assert _j("no", "sec") not in src
    assert _j("adversary", "-verdict") not in src


# --- Validation & HOME / path guards ---


def test_require_exact_str_and_forbidden_chars() -> None:
    assert MOD._require_exact_str("hello", "x") == "hello"
    for bad in (_SubStr("hello"), b"hello", 123, None, "", " lead", "trail "):
        with pytest.raises(ValueError):
            MOD._require_exact_str(bad, "x")
    for ch in (
        "\x00",
        "\t",
        "\n",
        "\r",
        "\x1b",
        "\x07",
        "\x7f",
        "\x85",
        "\x9b",
        "\u200b",
        "\u202e",
        "\ufeff",
        "\ud800",
        "\u2028",
        "\u2029",
    ):
        with pytest.raises(ValueError):
            MOD._require_exact_str("ok" + ch + "val", "x")


def test_validate_home() -> None:
    assert MOD._validate_home("/tmp/a..b") == Path("/tmp/a..b")
    for bad in (
        _SubStr("/tmp/x"),
        "",
        "relative/path",
        "/tmp/../etc",
        "../etc",
        " /tmp/x",
        "/tmp/x ",
        "/tmp/x\x00y",
        "/tmp/x\ty",
        "/tmp/x\ny",
        "/tmp/x\ry",
        "/tmp/x\x1b[31my",
        "/tmp/x\u202ey",
        "/" + "a" * (MOD.MAX_PATH_BYTES + 1),
    ):
        with pytest.raises(ValueError):
            MOD._validate_home(bad)


def test_resolve_home_present_invalid_fails_closed() -> None:
    with mock.patch.dict(os.environ, {"HOME": "relative/bad"}, clear=False), pytest.raises(ValueError):
        MOD._resolve_home()


def test_resolve_home_absent_uses_validated_passwd() -> None:
    env_without_home = {k: v for k, v in os.environ.items() if k != "HOME"}
    fake_pw = types.SimpleNamespace(pw_dir="/tmp/valid..home")
    with (
        mock.patch.dict(os.environ, env_without_home, clear=True),
        mock.patch.object(MOD.pwd, "getpwuid", return_value=fake_pw),
    ):
        assert MOD._resolve_home() == Path("/tmp/valid..home")
    bad_pw = types.SimpleNamespace(pw_dir="../evil")
    with (
        mock.patch.dict(os.environ, env_without_home, clear=True),
        mock.patch.object(MOD.pwd, "getpwuid", return_value=bad_pw),
        pytest.raises(ValueError),
    ):
        MOD._resolve_home()


def test_validate_path_arg() -> None:
    assert MOD._validate_path_arg("bottom.toml", "config") == Path("bottom.toml")
    assert MOD._validate_path_arg("./bottom.toml", "config") == Path("./bottom.toml")
    assert MOD._validate_path_arg("/tmp/a..b/bottom.toml", "config") == Path("/tmp/a..b/bottom.toml")
    for bad in ("", "   ", "/tmp/dir/", ".", "../a.toml", "/tmp/../a.toml", "a\x00b.toml", "a\nb.toml", "a\tb.toml"):
        with pytest.raises(ValueError):
            MOD._validate_path_arg(bad, "config")


# --- Safe file I/O ---


def test_read_regular_file_flags_and_utf8(tmp_path: Path) -> None:
    f = tmp_path / "a..b.toml"
    f.write_text("ok = true\n", encoding="utf-8")
    seen_flags: list[int] = []
    real_open = os.open

    def spy_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        seen_flags.append(flags)
        return real_open(path, flags, *args, **kwargs)

    with mock.patch.object(MOD.os, "open", side_effect=spy_open):
        assert MOD._read_regular_file_text(f, max_bytes=1024) == "ok = true\n"
    expected = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    assert seen_flags == [expected]


def test_read_regular_file_rejects_symlink_dir_fifo_bad_utf8_and_size(tmp_path: Path) -> None:
    target = tmp_path / "real.toml"
    target.write_text("x = 1\n", encoding="utf-8")
    link = tmp_path / "link.toml"
    link.symlink_to(target)
    with pytest.raises(OSError):
        MOD._read_regular_file_text(link, max_bytes=1024)

    with pytest.raises(ValueError):
        MOD._read_regular_file_text(tmp_path, max_bytes=1024)

    fifo = tmp_path / "pipe.toml"
    os.mkfifo(str(fifo))
    with pytest.raises(ValueError):
        MOD._read_regular_file_text(fifo, max_bytes=1024)

    bad_utf8 = tmp_path / "bad.toml"
    bad_utf8.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(UnicodeDecodeError):
        MOD._read_regular_file_text(bad_utf8, max_bytes=1024)

    big = tmp_path / "big.toml"
    big.write_text("a" * 100, encoding="utf-8")
    with pytest.raises(ValueError):
        MOD._read_regular_file_text(big, max_bytes=50)

    # Simulate a growing file whose fstat reports st_size=0.
    fake_st = types.SimpleNamespace(st_mode=0o100600, st_size=0)
    with mock.patch.object(MOD.os, "fstat", return_value=fake_st), pytest.raises(ValueError):
        MOD._read_regular_file_text(big, max_bytes=50)


# --- Strict JSON pre-parse gate ---


def test_strict_json_loads_valid_and_surrogate_pair() -> None:
    assert MOD._strict_json_loads('{"a": 1, "emoji": "\\uD83D\\uDE00"}') == {
        "a": 1,
        "emoji": "\U0001f600",
    }
    assert MOD._strict_json_loads("true") is True
    assert MOD._strict_json_loads("false") is False


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        '{"a": 1, "a": 2}',
        '{"a": 1, "\\u0061": 2}',
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": -Infinity}',
        '{"x": 1e999}',
        '{"x": 1e10000}',
        '{"x": ' + "1" * 65 + "}",
        '{"x": 01}',
        '{"x": 1.}',
        '{"x": 1e}',
        '{"x": "\\uD800"}',
        '{"x": "\\uDC00"}',
        '{"x": "\\uD800\\u0041"}',
        '{"x": "\ud800"}',
        '{"x": "a\x00b"}',
        '{"x": "a\nb"}',
        "[" * 33 + "]" * 33,
        "{" * 33 + "}" * 33,
        '{"a": 1,}',
    ],
)
def test_strict_json_loads_rejects_bad_inputs(raw: str) -> None:
    with pytest.raises(ValueError):
        MOD._strict_json_loads(raw)


def test_strict_json_loads_limits() -> None:
    with pytest.raises(ValueError):
        MOD._strict_json_loads('{"a": 1}', max_bytes=4)
    with pytest.raises(ValueError):
        MOD._strict_json_loads('{"a": "\u00e9\u00e9\u00e9"}', max_bytes=10)
    with pytest.raises(ValueError):
        MOD._strict_json_loads("[1, 2, 3, 4]", max_nodes=3)


# --- Strict TOML pre-parse gate ---


def test_strict_toml_loads_valid() -> None:
    sample = (
        "# comment with [ {\n"
        '[processes]\n'
        'split_command = true\n'
        'note = """hello "" world"""""\n'
        "raw = '''a 'b' c'''\n"
        "ratio = 1.5\n"
        "count = 1_000\n"
        "color = 0x123456\n"
        'emoji = "\\U0001F600"\n'
        "[[groups]]\n"
        'name = "dev"\n'
    )
    parsed = MOD._strict_toml_loads(sample)
    assert parsed["processes"]["split_command"] is True
    assert parsed["processes"]["note"] == 'hello "" world""'
    assert parsed["groups"] == [{"name": "dev"}]


@pytest.mark.parametrize(
    "raw",
    [
        "x = inf\n",
        "x = -inf\n",
        "x = nan\n",
        "x = +nan\n",
        "x = 1e999\n",
        "x = 1e-999\n",
        "x = " + "1" * 65 + "\n",
        "x = 0x" + "1" * 260 + "\n",
        'x = "\\uD800"\n',
        'x = "\\U0000DC00"\n',
        'x = "\\U00110000"\n',
        'x = "\ud800"\n',
        'x = "a\x00b"\n',
        'x = "a\x1bb"\n',
        'x = """unterminated\n',
        'x = """too many""""""\n',
        "a = 1\na = 2\n",
        ".".join(f"k{i}" for i in range(34)) + " = 1\n",
        "[" + ".".join(f"k{i}" for i in range(34)) + "]\n",
        "x = " + "[" * 33 + "]" * 33 + "\n",
        "x = " + "{a = " * 33 + "1" + "}" * 33 + "\n",
        "[unclosed\n",
        "[[single_close]\n",
        "x = [1, 2\n",
        "x = }\n",
    ],
)
def test_strict_toml_loads_rejects_bad_inputs(raw: str) -> None:
    with pytest.raises(ValueError):
        MOD._strict_toml_loads(raw)


def test_strict_toml_loads_parser_unavailable_and_post_validate() -> None:
    with (
        mock.patch.object(MOD, "tomllib", None),
        pytest.raises(ValueError, match="TOML parser unavailable"),
    ):
        MOD._strict_toml_loads("a = 1\n")
    with pytest.raises(ValueError):
        MOD._validate_parsed_toml({"x": float("nan")})
    with pytest.raises(ValueError):
        MOD._validate_parsed_toml({"x": 10**65})
    with pytest.raises(ValueError):
        MOD._validate_parsed_toml({"x": object()})
    with pytest.raises(ValueError):
        MOD._strict_toml_loads("a = 1\nb = 2\nc = 3\n", max_nodes=3)


# --- make_strict, leaves, describe, main ---


def test_make_strict_iterative_and_cycle_safe() -> None:
    schema: dict[str, Any] = {
        "properties": {"a": {"type": "integer"}},
        "nested": [{"properties": {"b": {"type": "string"}}, "additionalProperties": True}],
        "bad_props": {"properties": "not-a-dict"},
    }
    schema["self"] = schema
    MOD.make_strict(schema)
    assert schema["additionalProperties"] is False
    assert schema["nested"][0]["additionalProperties"] is True
    assert "additionalProperties" not in schema["bad_props"]


def test_leaves_iterative_and_bounded() -> None:
    deep_a = _FakeValidationError("deep A", absolute_path=("processes", "x"), schema_path=(1, "a"))
    deep_b = _FakeValidationError("deep B", absolute_path=("processes", "y"), schema_path=(1, "b"))
    shallow = _FakeValidationError("shallow", absolute_path=(), schema_path=(0, "a"))
    root = _FakeValidationError("root", context=[shallow, deep_a, deep_b])
    assert [e.message for e in MOD.leaves(root)] == ["deep A", "deep B"]

    cyc = _FakeValidationError("cyc", schema_path=(0,))
    cyc.context = [cyc]
    assert list(MOD.leaves(cyc)) == []

    no_sp = _FakeValidationError("no sp", schema_path=())
    parent = _FakeValidationError("parent", context=[no_sp])
    assert list(MOD.leaves(parent)) == [parent]


def test_describe_caps_unknown_keys_and_skips_huge_difflib() -> None:
    props = {f"opt_{i}": {"type": "boolean"} for i in range(10)}
    inst = {f"bad_{i}": True for i in range(80)}
    err = _FakeValidationError(
        "extra",
        validator="additionalProperties",
        instance=inst,
        schema={"properties": props},
    )
    text = MOD.describe(err)
    assert "... (16 more unknown keys)" in text

    big_props = {f"k{i}": {"type": "boolean"} for i in range(300)}
    big_key = "x" * 200
    err2 = _FakeValidationError(
        "extra",
        validator="additionalProperties",
        instance={big_key: True},
        schema={"properties": big_props},
    )
    t0 = time.monotonic()
    text2 = MOD.describe(err2)
    assert time.monotonic() - t0 < 0.06
    assert "did you mean" not in text2


def test_main_cli_valid_typo_and_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    schema_path = tmp_path / "bottom.json"
    schema_path.write_text(
        json.dumps(
            {
                "type": "object",
                "properties": {
                    "processes": {
                        "anyOf": [
                            {"type": "boolean"},
                            {
                                "type": "object",
                                "properties": {
                                    "table": {
                                        "type": "object",
                                        "properties": {
                                            "split_command": {"type": "boolean"},
                                        },
                                    }
                                },
                            },
                        ]
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    valid_cfg = tmp_path / "ok.toml"
    valid_cfg.write_text("[processes.table]\nsplit_command = true\n", encoding="utf-8")
    assert MOD.main([str(valid_cfg), "--schema", str(schema_path)]) == 0
    out = capsys.readouterr()
    assert out.out == f"ok: {valid_cfg}\n"
    assert out.err == ""

    typo_cfg = tmp_path / "typo.toml"
    typo_cfg.write_text("[processes.table]\nsplit_comand = true\n", encoding="utf-8")
    assert MOD.main([str(typo_cfg), "--schema", str(schema_path)]) == 1
    out = capsys.readouterr()
    assert "unknown key 'split_comand' (did you mean 'split_command'?)" in out.out

    # Hostile unknown key with ANSI escape and synthetic secret must be sanitized.
    fake_tok = _j("g", "hp_", "a1b2c3d4" * 4)
    hostile_cfg = tmp_path / "hostile.toml"
    hostile_cfg.write_text(
        '[processes.table]\n"\\u001b[31m' + fake_tok + '" = true\n',
        encoding="utf-8",
    )
    assert MOD.main([str(hostile_cfg), "--schema", str(schema_path)]) == 1
    out = capsys.readouterr()
    assert "\x1b" not in out.out
    assert fake_tok not in out.out
    assert "[REDACTED]" in out.out

    # Non-object/non-bool schema root -> exit 2.
    bad_schema = tmp_path / "bad.json"
    bad_schema.write_text("[1, 2, 3]", encoding="utf-8")
    assert MOD.main([str(valid_cfg), "--schema", str(bad_schema)]) == 2
    assert "cannot read input:" in capsys.readouterr().err

    # Traversal path -> exit 2.
    assert MOD.main([str(tmp_path / ".." / "ok.toml"), "--schema", str(schema_path)]) == 2
    assert "cannot read input:" in capsys.readouterr().err

    # Invalid HOME with default config -> exit 2.
    with mock.patch.dict(os.environ, {"HOME": "relative/bad"}, clear=False):
        assert MOD.main([]) == 2
    assert "cannot read input:" in capsys.readouterr().err

    # Symlink config -> exit 2.
    sym = tmp_path / "sym.toml"
    sym.symlink_to(valid_cfg)
    assert MOD.main([str(sym), "--schema", str(schema_path)]) == 2
    assert "cannot read input:" in capsys.readouterr().err


# --- Diagnostic sanitizer tests (multi-arg _j for every synthetic secret) ---


def _build_secret_probes() -> list[tuple[str, str, list[str]]]:
    pem_hdr = _j("-----", "BEGIN ", "RSA ", "PRIVATE ", "KEY-----")
    pem_ftr = _j("-----", "END ", "RSA ", "PRIVATE ", "KEY-----")
    pem_body = _j("abc", "def", "123", "456") * 3
    putty_hdr = _j("PuTTY-", "User-Key-File-3", ": ssh-ed25519")
    der_b64 = _j("MIIE", "owIB", "AAKCAQ") + "a" * 44
    der_b64_pkcs8 = _j("MIIE", "vQIBADAN", "BgkqhkiG", "0123456789abcdef")
    der_b64_ec = _j("MIGH", "AgEA", "MBMGByqGSM49", "AgEGCCqGSM49AwEH")
    der_b64_ed = _j("MC4C", "AQAw", "BQYDK2VwBCIE", "abcdef0123456789")
    der_b64_miid = _j("MIID", "vQIBADAN", "BgkqhkiG", "0123456789abcdef")
    der_hex = _j("3082", "010a", "020100") + "ab" * 24

    gh_tok = _j("g", "hp_", "z9y8x7w6" * 3)
    gh_pat = _j("github", "_pat_", "11AA" * 6)
    oai_tok = _j("sk", "-proj-", "ab12cd34" * 3)
    ant_tok = _j("sk", "-ant-", "ef56gh78" * 3)
    raw_sk = _j("sk", "-", "qwert12345" * 2)
    stripe_tok = _j("sk", "_live_", "99aa88bb77cc")
    pypi_tok = _j("py", "pi-", "AgEI", "cHlwaS5vcmc", "a1b2c3d4" * 4)
    sendgrid_tok = _j("SG", ".", "abcdefghij12", ".", "zyxwvutsrq98")
    xai_tok = _j("xai", "-", "1234abcd" * 2)
    gl_tok = _j("gl", "pat-", "5566aabb" * 2)
    google_oauth = _j("ya", "29.", "mnbv0987" * 2)
    hf_tok = _j("hf", "_", "lkjh1234" * 2)
    npm_tok = _j("npm", "_", "poiu5678" * 2)
    slack_tok = _j("xox", "b-", "111-222-333-444")
    slack_app = _j("xapp", "-1-", "999-888-777-666")
    aiza_tok = _j("AI", "za", "k" * 35)
    aws_key = _j("AK", "IA", "ABCDEFGHIJKLMNOP")
    disc_19 = _j("M", "a" * 18, ".", "b" * 6, ".", "c" * 32)
    disc_m = _j("M", "a" * 23, ".", "b" * 6, ".", "c" * 25)
    disc_o = _j("O", "a" * 25, ".", "b" * 6, ".", "c" * 32)
    disc_mfa = _j("mfa", ".", "d" * 24)
    disc_wh_id = _j("1234567890", "12345678")
    disc_wh_tok = _j("ab12", "cd34") * 5
    disc_wh = _j("https://", "discord.com", "/api/webhooks/", disc_wh_id, "/", disc_wh_tok)
    disc_wh_app = _j("https://", "discordapp.com", "/api/webhooks/", disc_wh_id, "/", disc_wh_tok)
    disc_wh_esc = _j(
        "https:\\/\\/", "discord.com", "\\/api\\/webhooks\\/", disc_wh_id, "\\/", disc_wh_tok
    )
    disc_wh_pct = _j(
        "https%3a%2f%2f",
        "discord.com",
        "%2fapi%2fwebhooks%2f",
        disc_wh_id,
        "%2f",
        disc_wh_tok,
    )
    jwt_tok = _j("ey", "JhbGciOi", ".", "ey", "JzdWIiOi", ".", "sig", "123456")
    slack_hook_secret = _j("T000", "/B000/", "x1y2z3w4")
    slack_hook = _j("https://", "hooks.slack.com", "/services/", slack_hook_secret)
    slack_hook_esc = _j("https:\\/\\/", "hooks.slack.com", "\\/services\\/", slack_hook_secret)
    pw = _j("s3cr3t", "P4ss", "word")
    usr = _j("al", "ice")
    val = _j("v4l", "u3", "x9y8")

    return [
        ("pem_multiline", _j(pem_hdr, "\n", pem_body, "\n", pem_ftr, "\nafter"), [pem_hdr, pem_body]),
        ("pem_unterminated", _j(pem_hdr, "\n", pem_body), [pem_body]),
        ("putty", _j(putty_hdr, "\nEncryption: none\nKey: ", pw, "\n\nok"), [pw]),
        ("der_b64", _j("blob ", der_b64, " end"), [der_b64]),
        ("der_b64_pkcs8", _j("blob ", der_b64_pkcs8, " end"), [der_b64_pkcs8]),
        ("der_b64_pkcs8_eq", _j("key=", der_b64_pkcs8), [der_b64_pkcs8]),
        ("der_b64_ec", _j("ec ", der_b64_ec, " end"), [der_b64_ec]),
        ("der_b64_ed", _j("ed ", der_b64_ed, " end"), [der_b64_ed]),
        ("der_b64_miid", _j("miid ", der_b64_miid, " end"), [der_b64_miid]),
        ("der_hex", _j("hex ", der_hex, " end"), [der_hex]),
        ("hdr_auth_multispace", _j("Authorization:   Bearer   ", val), [val]),
        ("hdr_auth_obs_fold", _j("Authorization: Bearer\n\t", val, "\nX-Ok: 1"), [val]),
        ("hdr_auth_leading_fold", _j("Authorization:\n  Bearer ", val, "\nX-Ok: 1"), [val]),
        ("hdr_auth_crlf", _j("Proxy-Authorization: Basic ", val, "\r\nX-Ok: 1"), [val]),
        ("hdr_cookie", _j("Cookie: sid=", val, "; a=1\nX-Ok: 1"), [val]),
        ("hdr_x_goog_api_key", _j("X-Goog-Api-Key: ", val), [val]),
        ("hdr_x_goog_sig", _j("X-Goog-Signature: ", val), [val]),
        ("hdr_x_amz_sig", _j("X-Amz-Signature: ", val), [val]),
        ("hdr_private_token", _j("Private-Token: ", val), [val]),
        ("hdr_api_key_sp", _j("API ", "Key: ", pw), [pw]),
        ("hdr_api_key_multispace", _j("API  ", "Key: ", pw), [pw]),
        ("hdr_api_key_quoted", _j('{"api-key": "', val, '", "ok": 1}'), [val]),
        ("hdr_auth_json_esc", _j('{\\"Authorization\\": \\"Bearer ', val, '\\", \\"ok\\": 1}'), [val]),
        ("scheme_bearer", _j("failed Bearer ", val), [val]),
        ("scheme_bearer_prose", _j("error using Bearer ", pw, " for call"), [pw]),
        ("scheme_basic", _j("header Basic ", val), [val]),
        ("scheme_basic_prose", _j("got Basic ", pw, " failure"), [pw]),
        ("scheme_digest", _j('Digest username="u", response="', val, '"'), [val]),
        ("scheme_hawk", _j('Hawk id="u", mac="', val, '"'), [val]),
        ("scheme_sigv4", _j("AWS4-HMAC-SHA256 Credential=abc, Signature=", val), [val]),
        ("scheme_token_cred", _j("Token ", gh_tok), [gh_tok]),
        ("yaml_secret", _j("password: ", pw, "\nuser: ok"), [pw]),
        ("yaml_block_scalar", _j("secret: |-\n  ", pw, "\n  more\nok: true"), [pw]),
        ("json_secret", _j('{"api_key": "', val, '"}'), [val]),
        ("json_esc_secret", _j('{\\"client_secret\\": \\"', val, '\\"}'), [val]),
        ("query_params", _j("https://e.example/p?otp=", val, "&totp=654321&code=", pw), [val, "654321", pw]),
        ("matrix_param", _j("https://e.example/p;token=", val), [val]),
        ("fragment_param", _j("https://e.example/p#access_token=", val), [val]),
        ("bare_otp", _j("otp=", val), [val]),
        ("bare_totp", _j("totp=", val), [val]),
        ("bare_auth_code", _j("auth_code=", val), [val]),
        ("bare_hmac", _j("hmac=", val), [val]),
        ("bare_x_goog_sig", _j("x_goog_sig=", val), [val]),
        ("pct1_query_code", _j("cb%3fcode%3d", val), [val]),
        ("pct2_query_key", _j("cb%253fkey%253d", val), [val]),
        ("uri_raw", _j("https://", usr, ":", pw, "@e.example/p"), [pw]),
        ("uri_at_in_pw", _j("https://", usr, ":p@ss", pw, "@e.example/p"), [pw]),
        ("uri_slash_in_pw", _j("https://", usr, ":p/", pw, "@e.example/p"), [pw]),
        ("slash_only_pw", _j("https://", usr, ":/", pw, "@e.example"), [pw]),
        ("slash_only_pw_bs", _j("https://", usr, ":\\/", pw, "@e.example"), [pw]),
        ("slash_only_pw_pct", _j("https://", usr, ":%2f", pw, "@e.example"), [pw]),
        ("slash_only_pw_dbl", _j("https://", usr, "://", pw, "@e.example"), [pw]),
        ("slash_only_pw_empty_host", _j("https:///", pw, "@e.example"), [pw]),
        ("at_slash_bare", _j("https://@/", pw, "@e.example"), [pw]),
        ("uri_pct1", _j("next=https%3A%2F%2F", usr, "%3A", pw, "%40e.example%2Fp"), [pw]),
        ("uri_pct2", _j("next=https%253A%252F%252F", usr, "%253A", pw, "%2540e.example"), [pw]),
        ("uri_bs_scheme", _j("https:\\/\\/", usr, ":", pw, "@e.example\\/p"), [pw]),
        ("uri_bs_dbl_slash", _j("next=\\/\\/", usr, ":", pw, "@e.example"), [pw]),
        ("uri_double_bs_scheme", _j("https:\\\\/\\\\/", usr, ":", pw, "@e.example\\\\/p"), [pw]),
        ("next_raw_uri", _j("https://ok.example/cb?next=https://", usr, ":", pw, "@e.example"), [pw]),
        ("eq_dbl_slash", _j("eq_dbl_slash_x=//", usr, ":", pw, "@e.example/p"), [pw]),
        ("eq_dbl_slash_red", _j("eq_dbl_slash_r=//[REDACTED] ", pw, "@e.example"), [pw]),
        ("eq_dbl_slash_red_sp2", _j("token=", "//[REDACTED] ", pw), [pw]),
        ("eq_tri_slash_red_sp2", _j("token=", "///[REDACTED] ", pw), [pw]),
        ("eq_pct_dbl_slash_red_pct20", _j("token=", "%2F%2F[REDACTED]%20", pw), [pw]),
        ("eq_pct_dbl_slash_red_sp2", _j("token=", "%2F%2F[REDACTED] ", pw), [pw]),
        ("eq_dbl_slash_sp_red_sp2", _j("token=", "// [REDACTED] ", pw), [pw]),
        ("eq_https_red_sp2", _j("token=", "https://[REDACTED] ", pw), [pw]),
        ("url_tri_slash_red_uri", _j("url=", "///[REDACTED] ", pw, "@e.example/a"), [pw]),
        ("bare_user_pass", _j(usr, ":", pw, "@e.example"), [pw]),
        ("smug_uri_space", _j("https://[REDACTED] ", pw, "@e.example"), [pw]),
        ("red_smug_at_slash", _j("https://[REDACTED]@/", pw, "@e.example/a"), [pw]),
        ("red_smug_at_slash_pct", _j("https://[REDACTED]%40%2f", pw, "%40e.example/a"), [pw]),
        ("smug_dbl_slash_space", _j("// [REDACTED] ", pw, "@e.example"), [pw]),
        ("smug_dbl_slash_attached", _j("// [REDACTED]", pw, "@e.example"), [pw]),
        ("smug_double_bracket", _j("https://[[REDACTED]]:", pw, "@e.example"), [pw]),
        ("smug_red_suffix", _j("token=[REDACTED]", pw), [pw]),
        ("smug_dbl_bracket_eq_sp", _j("token=[[REDACTED]] ", pw), [pw]),
        ("red_smug_tok_sp_eq", _j("token=[REDACTED] ", pw), [pw]),
        ("red_smug_tok_sp_eq_q", _j("https://e.example/p?token=[REDACTED] ", pw, "&ok=1"), [pw]),
        ("red_smug_tok_sp_scheme", _j("Token [REDACTED] ", pw), [pw]),
        ("smug_bearer_space", _j("Bearer [REDACTED] ", pw), [pw]),
        ("smug_bearer_dbl_slash", _j("Bearer ", "//[REDACTED] ", pw), [pw]),
        ("smug_basic_space", _j("Basic [REDACTED] ", pw), [pw]),
        ("smug_flag_space", _j("--token [REDACTED] ", pw), [pw]),
        ("smug_flag_dbl_slash", _j("--token ", "//[REDACTED] ", pw), [pw]),
        ("smug_user_space_colon", _j("cu", "rl -u [REDACTED] ", usr, ":", pw), [pw]),
        ("smug_header_fold", _j("Authorization: [REDACTED]\n  ", pw), [pw]),
        ("cli_token", _j("tool --token ", val), [val]),
        ("cli_token_url", _j("cu", "rl --token ", val, " https://e.example"), [val]),
        ("cli_oauth2_bearer", _j("cu", "rl --oauth2-bearer ", pw, " https://e.example"), [pw]),
        ("cli_oauth2_bearer_eq", _j("cu", "rl --oauth2-bearer=", pw), [pw]),
        ("cli_oauth_token", _j("cu", "rl --oauth-token ", pw, " https://e.example"), [pw]),
        ("cli_api_key_eq", _j("tool --api-key=", val), [val]),
        ("cli_password_quoted", _j('tool --password "', pw, ' arg"'), [pw]),
        ("cli_user_colon", _j("cu", "rl --user ", usr, ":", pw, " https://e.example"), [pw]),
        ("cli_proxy_user", _j("cu", "rl --proxy-user ", usr, ":", pw), [pw]),
        ("cli_short_u", _j("cu", "rl -", "u ", usr, ":", pw, " https://e.example"), [pw]),
        ("cli_short_u_attached", _j("cu", "rl -", "u", usr, ":", pw), [pw]),
        ("cli_short_U", _j("cu", "rl -", "U ", usr, ":", pw), [pw]),
        ("tok_ghp", gh_tok, [gh_tok]),
        ("repr_ansi_tok", _j("{'\\x1b[31m", gh_tok, "': True}"), [gh_tok, "\\x1b[31m"]),
        ("tok_gh_pat", gh_pat, [gh_pat]),
        ("tok_oai", oai_tok, [oai_tok]),
        ("tok_ant", ant_tok, [ant_tok]),
        ("tok_sk", raw_sk, [raw_sk]),
        ("tok_stripe", stripe_tok, [stripe_tok]),
        ("tok_pypi", pypi_tok, [pypi_tok]),
        ("tok_sendgrid", sendgrid_tok, [sendgrid_tok]),
        ("tok_xai", xai_tok, [xai_tok]),
        ("tok_gl", gl_tok, [gl_tok]),
        ("tok_google_oauth", google_oauth, [google_oauth]),
        ("tok_hf", hf_tok, [hf_tok]),
        ("tok_npm", npm_tok, [npm_tok]),
        ("tok_slack", slack_tok, [slack_tok]),
        ("tok_slack_app", slack_app, [slack_app]),
        ("tok_aiza", aiza_tok, [aiza_tok]),
        ("tok_aws", aws_key, [aws_key]),
        ("tok_disc_19", disc_19, [disc_19]),
        ("tok_disc_m", disc_m, [disc_m]),
        ("tok_disc_o", disc_o, [disc_o]),
        ("tok_disc_mfa", disc_mfa, [disc_mfa]),
        ("tok_disc_wh", disc_wh, [disc_wh_id, disc_wh_tok]),
        ("tok_disc_wh_app", disc_wh_app, [disc_wh_id, disc_wh_tok]),
        ("tok_disc_wh_esc", disc_wh_esc, [disc_wh_id, disc_wh_tok]),
        ("tok_disc_wh_pct", disc_wh_pct, [disc_wh_id, disc_wh_tok]),
        ("tok_jwt", jwt_tok, [jwt_tok]),
        ("tok_slack_hook", slack_hook, [slack_hook_secret]),
        ("tok_slack_hook_esc", slack_hook_esc, [slack_hook_secret]),
    ]


def test_sanitizer_redaction_and_idempotency() -> None:
    for name, payload, forbidden in _build_secret_probes():
        once = MOD.sanitize_diagnostic(payload)
        twice = MOD.sanitize_diagnostic(once)
        assert once == twice, f"not idempotent: {name}: {once!r} vs {twice!r}"
        assert "[REDACTED]" in once, f"missing redaction marker: {name}: {once!r}"
        assert "[[REDACTED]]" not in once, f"double bracket leaked: {name}: {once!r}"
        assert "[REDACTED][REDACTED]" not in once, f"repeated redaction: {name}: {once!r}"
        for secret in forbidden:
            assert secret not in once, f"secret leaked in {name}: {once!r}"

        f1 = MOD._format_diagnostic(payload)
        f2 = MOD._format_diagnostic(f1)
        assert f1 == f2, f"format not idempotent: {name}"


def test_sanitizer_standalone_scheme_exact_idempotency() -> None:
    pw = _j("s3cr3t", "Z9xQ7", "mK2p")
    assert (
        MOD.sanitize_diagnostic(_j("error using Bearer ", pw, " for call"))
        == "error using Bearer [REDACTED] for call"
    )
    assert (
        MOD.sanitize_diagnostic(_j("got Basic ", pw, " failure"))
        == "got Basic [REDACTED] failure"
    )
    assert (
        MOD.sanitize_diagnostic(_j("token=[REDACTED] ", pw, " status=ok"))
        == "token=[REDACTED] status=ok"
    )
    assert (
        MOD.sanitize_diagnostic(_j("https://[REDACTED]@/", pw, "@e.example/a"))
        == "https://[REDACTED]@e.example/a"
    )


def test_sanitizer_eq_dbl_slash_redacted_idempotency() -> None:
    pw = _j("s3cr3t", "Z9xQ7", "mK2p")
    for payload in (
        _j("token=", "//[REDACTED] ", pw),
        _j("token=", "%2F%2F[REDACTED]%20", pw),
        _j("token=", "%2F%2F[REDACTED] ", pw),
        _j("token=", "///[REDACTED] ", pw),
        _j("token=", "// [REDACTED] ", pw),
        _j("token=", "https://[REDACTED] ", pw),
    ):
        once = MOD.sanitize_diagnostic(payload)
        assert once == "token=[REDACTED]", f"unexpected pass-1 output for {payload!r}: {once!r}"
        assert MOD.sanitize_diagnostic(once) == once

    # Preserve benign trailing words and non-secret url=//[REDACTED].
    benign_tok = MOD.sanitize_diagnostic(_j("token=", "//[REDACTED] ", "ok"))
    assert benign_tok == "token=[REDACTED] ok"
    assert MOD.sanitize_diagnostic(benign_tok) == benign_tok

    benign_url = _j("url=", "//[REDACTED]")
    assert MOD.sanitize_diagnostic(benign_url) == benign_url
    assert MOD.sanitize_diagnostic(benign_url + " ok") == benign_url + " ok"


def test_sanitizer_ansi_and_controls() -> None:
    raw = "a\x1b[31mred\x1b[0m\x1b]52;c;QUJD\x07 \x9b32m \x9d0;t\x9c \u202e \u200b \ufeff \ud800 \x00 \x7f\nb\tc\r\nd\u2028e\u2029f"
    cleaned = MOD.sanitize_diagnostic(raw)
    assert cleaned == MOD.sanitize_diagnostic(cleaned)
    for bad in ("\x1b", "\x9b", "\x9d", "\x07", "\x9c", "\u202e", "\u200b", "\ufeff", "\ud800", "\x00", "\x7f", "\r", "\u2028", "\u2029"):
        assert bad not in cleaned
    assert "a" in cleaned and "red" in cleaned and "\nb\tc\nd\ne\nf" in cleaned


def test_sanitizer_preserves_benign_strings() -> None:
    benign = [
        _j("git", "@github.com:org/repo.git"),
        "https://example.com/path?foo=bar",
        "https://example.com/@alice",
        "https://example.com/@alice/post",
        "https://example.com:8080/@alice",
        "https://example.com:8080/users/@alice",
        "https://[REDACTED]@example.com/path/@alice",
        _j("mail", "to:alice@example.com"),
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0",
        "[REDACTED]",
        "[ok=[REDACTED]]",
        "ok: /tmp/bottom.toml",
        "unknown key 'split_comand' (did you mean 'split_command'?)",
        "'foo' is not of type 'boolean'",
        "Basic auth failed",
        "Digest mismatch",
        "token expired",
        "error using Bearer [REDACTED] for call",
        "got Basic [REDACTED] failure",
        "tool --token [REDACTED] output",
        "curl -u [REDACTED] https://example.com",
        "curl --oauth2-bearer [REDACTED] https://example.com",
        "token=[REDACTED] status=ok",
        "url=//[REDACTED]",
        'Authorization: ""',
        "API Key: ",
        "password: null",
        "secret: true",
        "--token --other-flag",
        "prefix-uid=100",
    ]
    for s in benign:
        assert MOD.sanitize_diagnostic(s) == s, f"mutated benign string: {s!r}"


def test_sanitizer_linear_time_probes() -> None:
    tail_secret = _j("g", "hp_", "z" * 24)
    probes = [
        ("benign_50k", "hello world 12345 " * 3000),
        ("benign_100k", "exit code=0 status=ok " * 4600),
        ("kv_miss_50k", "foo=bar baz=qux " * 3200),
        ("hdr_unclosed_50k", 'Authorization: "unclosed ' * 2100),
        ("yaml_block_50k", "secret: |\n  a\n" * 3500),
        ("red_repeat_50k", "https://[REDACTED] " * 2700),
        ("https_ats_up_4k", "https://" + _j("u", ":p@") * 4000 + "host"),
        ("https_ats_up_8k", "https://" + _j("u", ":p@") * 8000 + "host"),
        ("https_ats_raw_8k", "https://" + "a@" * 8000 + "host"),
        ("https_tail_100k", "https://example.com/" + "a" * 100000 + "@alice"),
        ("50k_basic", "Basic " + "a" * 50000),
        ("50k_json_esc", '{\\"a\\": \\"b\\"} ' * 3846),
        ("enc_https_bare_at_50k", "https%3A%2F%2F" + "a" * 50000 + "%40h"),
        ("dbl_bracket_red_50k", "token=[[REDACTED]] " * 2631),
        ("50k_cli_u", "-u " * 16666),
        ("red_tok_sp_50k", "token=[REDACTED] ok " * 2500),
        ("eq_dbl_slash_red_50k", "token=//[REDACTED] ok " * 2272),
    ]
    for name, payload in probes:
        t0 = time.monotonic()
        res = MOD.sanitize_diagnostic(payload)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.06, f"slow probe {name}: {elapsed:.4f}s"
        if name == "https_tail_100k":
            assert res == payload

    big_with_secret = ("plain text " * 9500) + tail_secret
    t0 = time.monotonic()
    res_secret = MOD.sanitize_diagnostic(big_with_secret)
    elapsed = time.monotonic() - t0
    assert elapsed < 0.06
    assert tail_secret not in res_secret
    assert res_secret.endswith("[REDACTED]")
