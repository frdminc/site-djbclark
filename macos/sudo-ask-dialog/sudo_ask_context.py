#!/usr/bin/env python3
"""Build rich, sanitized UI context for sudo-ask's native macOS dialog.

Takes the exact command argv and metadata flags from `bin/sudo-ask`, classifies
the request (Touch ID approval check vs approval window grant vs real root
command vs critical/sensitive command), resolves caller/Paseo/git context, and
emits a single JSON object on stdout.

Security invariants:
- Never hides or alters the verbatim shell-quoted command shown to the operator.
- Classifies a request as an `approval_check` ONLY when the effective program
  (after leading `-k` words, with no other sudo options or env assignments) is
  literally `/usr/bin/printf` or `/usr/bin/true`. Anything else — including
  `sh -c "printf ..."` — is treated as a real/sensitive root command.
- Strips control characters and Unicode BiDi override/isolate code points from
  all human-readable UI strings so untrusted text cannot spoof layout or labels.
- Pure stdlib, safe under `/usr/bin/python3 -I` (isolated mode).
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

# Unicode BiDi overrides/isolates and invisible formatting chars that can spoof UI text.
_BIDI_AND_CTRL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_SAFE_ARG_RE = re.compile(r"^[A-Za-z0-9_./=:,+@%-]+$")
_PASEO_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,128}$")

_SENSITIVE_PROGS = frozenset({
    "visudo", "csrutil", "nvram", "tccutil", "diskutil", "dscl", "dseditgroup",
    "sysadminctl", "security", "launchctl", "rm", "srm", "dd", "newfs_apfs",
    "su", "sudo", "crontab", "reboot", "shutdown", "halt",
})
_SENSITIVE_PATH_PREFIXES = (
    "/etc/sudoers", "/etc/pam.d", "/var/db/sudo-ask", "/usr/local/libexec",
    "/usr/local/sbin", "/Library/LaunchDaemons", "/Library/LaunchAgents",
    "/etc/ssh", "/var/db/dslocal", "/dev/disk",
)
_SHELL_INTERPRETERS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "fish",
})
_CODE_INTERPRETERS = frozenset({
    "python", "python3", "perl", "ruby", "node", "osascript",
})
_READONLY_PROGS = frozenset({
    "cat", "ls", "find", "rg", "grep", "head", "tail", "stat", "shasum",
    "sha256sum", "md5", "file", "du", "wc", "diff", "readlink", "realpath",
})


def sanitize(text: str, *, max_len: int = 400) -> str:
    """Strip control/BiDi chars and collapse whitespace for display fields."""
    cleaned = _BIDI_AND_CTRL_RE.sub(" ", text)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 1].rstrip() + "…"
    return cleaned


def quote_arg(arg: str) -> str:
    """Match bin/sudo-ask's unambiguous shell-quoting for the verbatim command box."""
    if not arg:
        return "''"
    if _SAFE_ARG_RE.match(arg):
        return arg
    if any(ord(c) < 32 or ord(c) == 127 for c in arg):
        # ANSI-C style $'...' so control chars/newlines are visible and unambiguous.
        out = ["$'"]
        for c in arg:
            o = ord(c)
            if c == "\\":
                out.append("\\\\")
            elif c == "'":
                out.append("\\'")
            elif c == "\n":
                out.append("\\n")
            elif c == "\r":
                out.append("\\r")
            elif c == "\t":
                out.append("\\t")
            elif o < 32 or o == 127:
                out.append(f"\\x{o:02x}")
            else:
                out.append(c)
        out.append("'")
        return "".join(out)
    return "'" + arg.replace("'", "'\\''") + "'"


def format_command(argv: list[str]) -> str:
    return " ".join(quote_arg(a) for a in argv)


def short_path(path: str, home: str | None = None) -> str:
    if not path:
        return ""
    h = home if home is not None else os.path.expanduser("~")
    if h and (path == h or path.startswith(h.rstrip("/") + "/")):
        return "~" + path[len(h.rstrip("/")):]
    return path


def human_seconds(secs: int) -> str:
    if secs < 60:
        return f"{secs}s"
    if secs % 3600 == 0:
        return f"{secs // 3600}h"
    if secs >= 3600:
        h, rem = divmod(secs, 3600)
        m = rem // 60
        return f"{h}h {m}m" if m else f"{h}h"
    m, s = divmod(secs, 60)
    return f"{m}m {s}s" if s else f"{m}m"


def format_ny_time(epoch: int) -> str:
    """Format an epoch timestamp in America/New_York 12-hour AM/PM."""
    try:
        from zoneinfo import ZoneInfo

        dt = datetime.datetime.fromtimestamp(epoch, tz=ZoneInfo("America/New_York"))
        tz_name = dt.strftime("%Z")
        return dt.strftime("%Y-%m-%d %I:%M %p ") + tz_name
    except (ImportError, KeyError, OSError, ValueError):
        dt = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M UTC")


def git_branch_for_dir(cwd: str) -> str | None:
    """Read current git branch/HEAD purely from files (no subprocess)."""
    try:
        cur = Path(cwd).resolve()
    except OSError:
        return None
    for parent in (cur, *cur.parents):
        dot_git = parent / ".git"
        if not dot_git.exists():
            continue
        git_dir: Path | None = None
        if dot_git.is_dir():
            git_dir = dot_git
        elif dot_git.is_file():
            try:
                raw = dot_git.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                return None
            if raw.startswith("gitdir:"):
                rel = raw[len("gitdir:"):].strip()
                p = Path(rel)
                git_dir = p if p.is_absolute() else (parent / p)
        if git_dir is None:
            return None
        head_file = git_dir / "HEAD"
        try:
            head = head_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return None
        if head.startswith("ref: refs/heads/"):
            return sanitize(head[len("ref: refs/heads/"):], max_len=80)
        if head.startswith("ref: "):
            return sanitize(head[len("ref: "):], max_len=80)
        if len(head) >= 7:
            return f"detached {head[:8]}"
        return None
    return None


def resolve_paseo_agent(
    env: dict[str, str],
) -> tuple[str | None, str | None]:
    """Return (provider, title) from local Paseo agent metadata when available."""
    aid = (env.get("PASEO_AGENT_ID") or "").strip()
    if not aid or not _PASEO_ID_RE.match(aid):
        return None, None
    paseo_home = Path(env.get("PASEO_HOME") or os.path.expanduser("~/.paseo"))
    agents_dir = paseo_home / "agents"
    if not agents_dir.is_dir():
        return None, None

    candidates: list[Path] = []
    agent_cwd = (env.get("PASEO_AGENT_CWD") or "").strip()
    if agent_cwd:
        slug = agent_cwd.lstrip("/").replace("/", "-")
        if slug:
            candidates.append(agents_dir / slug / f"{aid}.json")
    try:
        if not any(c.is_file() for c in candidates):
            # Bounded 1-level scan across workspace subdirectories.
            for sub in agents_dir.iterdir():
                if sub.is_dir() and not sub.is_symlink():
                    cand = sub / f"{aid}.json"
                    if cand.is_file():
                        candidates.append(cand)
                        break
    except OSError:
        pass

    for path in candidates:
        try:
            if path.is_symlink() or not path.is_file():
                continue
            if path.stat().st_size > 512 * 1024:
                continue
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            provider = sanitize(str(data.get("provider") or ""), max_len=40) or None
            title = sanitize(str(data.get("title") or ""), max_len=100) or None
            return provider, title
    return None, None


_KNOWN_TOOLS = (
    ("load-watch", "load-watch"),
    ("bgrun", "bgrun"),
    ("ade-merge-ready", "ade-merge-ready"),
    ("ade_window_exception", "ade-window-exception"),
    ("ade-window-exception", "ade-window-exception"),
    ("approval-gate", "approval-gate"),
    ("quiet_mac.py", "quiet-mac"),
    ("ansible-playbook", "ansible-playbook"),
    ("neofinder-spotlight-batch", "neofinder"),
    ("sudo-secretspec", "sudo-secretspec"),
    ("/bin/tired", "tired"),
)
_KNOWN_HARNESSES = (
    ("antigravity", "Antigravity"),
    ("/agy", "Antigravity"),
    ("claude", "Claude Code"),
    ("codex", "Codex"),
    ("paseo", "Paseo"),
    ("herdr", "herdr"),
    ("hermes", "Hermes"),
    ("cursor", "Cursor"),
    ("terminal.app", "Terminal"),
    ("iterm", "iTerm2"),
    ("ghostty", "Ghostty"),
    ("wezterm", "WezTerm"),
)


def inspect_ancestors(start_pid: int) -> tuple[str | None, str | None]:
    """Walk up to 14 ancestor processes to find (caller_tool, harness_name)."""
    tool_found: str | None = None
    harness_found: str | None = None
    pid = start_pid
    seen: set[int] = set()
    for _ in range(14):
        if pid <= 1 or pid in seen:
            break
        seen.add(pid)
        try:
            r = subprocess.run(
                ["/bin/ps", "-ww", "-o", "ppid=,args=", "-p", str(pid)],
                capture_output=True,
                text=True,
                timeout=0.5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            break
        if r.returncode != 0:
            break
        line = r.stdout.strip()
        if not line:
            break
        parts = line.split(None, 1)
        if not parts or not parts[0].isdigit():
            break
        ppid = int(parts[0])
        cmdline = parts[1] if len(parts) > 1 else ""
        low = cmdline.lower()
        if "sudo_ask_context.py" not in low and "/sudo-ask" not in low:
            if tool_found is None:
                for needle, label in _KNOWN_TOOLS:
                    if needle in low:
                        tool_found = label
                        break
            if harness_found is None:
                for needle, label in _KNOWN_HARNESSES:
                    if needle in low:
                        harness_found = label
                        break
        if tool_found and harness_found:
            break
        pid = ppid
    return tool_found, harness_found


def _strip_leading_k(argv: list[str]) -> tuple[int, list[str]]:
    i = 0
    while i < len(argv) and argv[i] == "-k":
        i += 1
    return i, argv[i:]


def _render_printf_message(args: list[str]) -> str:
    """Safely render `/usr/bin/printf FMT [ARGS...]` for human display."""
    if not args:
        return ""
    fmt = args[0]
    rest = args[1:]
    if fmt in ("%s\\n", "%s\n", "%s") and len(rest) == 1:
        return rest[0]
    # Replace %s placeholders sequentially without interpreting arbitrary escapes.
    out = fmt.replace("\\n", " ").replace("\\t", " ")
    for a in rest:
        if "%s" in out:
            out = out.replace("%s", a, 1)
        else:
            out += " " + a
    return out.strip()


def _classify_approval_probe(
    prog: str, prog_args: list[str], home: str
) -> dict[str, Any]:
    """Classify a strict `/usr/bin/printf` or `/usr/bin/true` Touch ID check."""
    msg = _render_printf_message(prog_args) if prog == "/usr/bin/printf" else ""
    clean_msg = sanitize(msg, max_len=600)

    # 1. load-watch ci decide: record LOCAL (skip CI-first) for <path> because: <why>
    m = re.match(
        r"^load-watch ci decide:\s*record\s+(LOCAL|PENDING)\b.*?\bfor\s+(\S+)\s+because:\s*(.+)$",
        clean_msg,
    )
    if m:
        mode, target, why = m.group(1), m.group(2), m.group(3).strip()
        target_short = short_path(target, home)
        base = os.path.basename(target.rstrip("/")) or target_short
        if mode == "LOCAL":
            title = "Allow Local Runs (Skip CI-First)"
            explanation = (
                "Touch ID verification only — runs /usr/bin/printf and makes no root "
                "system changes. Records a LOCAL decision in load-watch so builds and "
                "tests in this directory can run locally instead of CI-first."
            )
            strip = f"Allow Local Runs — {base}"
        else:
            title = "Record Pending CI Decision"
            explanation = (
                "Touch ID verification only — runs /usr/bin/printf and makes no root "
                "system changes. Records a PENDING decision in load-watch for this directory."
            )
            strip = f"Pending CI Decision — {base}"
        return {
            "category": "approval_check",
            "badge": f"APPROVAL CHECK · {mode} RUNS",
            "accent": "blue",
            "title": title,
            "explanation": explanation,
            "warning": "",
            "details": [
                {"label": "Target", "value": target_short, "tooltip": target},
                {"label": "Reason", "value": why},
            ],
            "strip_summary": sanitize(strip, max_len=90),
        }

    # 2. bg approve-local (one run, 3600 s) in <dir>: <cmd>
    m = re.match(
        r"^bg approve-local\s*\(([^)]+)\)\s+in\s+(\S+?):\s*(.+)$",
        clean_msg,
    )
    if m:
        scope, target, run_cmd = m.group(1), m.group(2), m.group(3)
        dur_m = re.search(r"(\d+)\s*s\b", scope)
        scope_nice = (
            f"one run ({human_seconds(int(dur_m.group(1)))})" if dur_m else scope
        )
        target_short = short_path(target, home)
        base = os.path.basename(target.rstrip("/")) or target_short
        return {
            "category": "approval_check",
            "badge": "APPROVAL CHECK · LOCAL BUILD",
            "accent": "blue",
            "title": "Approve Local Build Command",
            "explanation": (
                "Touch ID verification only — runs /usr/bin/printf and makes no root "
                "system changes. Authorizes bgrun to run the command below locally once."
            ),
            "warning": "",
            "details": [
                {"label": "Target", "value": target_short, "tooltip": target},
                {"label": "Local cmd", "value": run_cmd},
                {"label": "Scope", "value": scope_nice},
            ],
            "strip_summary": sanitize(f"Approve Local Build — {base}", max_len=90),
        }

    # 3. bgrun TICKET ...
    if "bgrun TICKET" in clean_msg:
        return {
            "category": "approval_check",
            "badge": "APPROVAL CHECK · LOCAL TICKET",
            "accent": "blue",
            "title": "Approve Local Build Ticket",
            "explanation": (
                "Touch ID verification only — runs /usr/bin/printf and makes no root "
                "system changes. Grants a time-limited bgrun ticket for local runs."
            ),
            "warning": "",
            "details": [{"label": "Ticket", "value": clean_msg}],
            "strip_summary": "Approve Local Build Ticket",
        }

    # 4. APPROVE (ade-merge-ready ...) in <repo>: PR <N> head <sha>
    m = re.match(
        r"^APPROVE\s*\(([^)]+)\)\s+in\s+(\S+?):\s*(.+)$",
        clean_msg,
    )
    if m:
        action, repo, target_desc = m.group(1), m.group(2), m.group(3)
        pr_m = re.search(r"PR\s+#?(\d+)", target_desc)
        pr_label = f"PR #{pr_m.group(1)}" if pr_m else target_desc[:40]
        return {
            "category": "approval_check",
            "badge": "APPROVAL CHECK · PR MERGE",
            "accent": "purple",
            "title": f"Approve Merge-Ready ({pr_label})",
            "explanation": (
                "Touch ID verification only — runs /usr/bin/printf and makes no root "
                "system changes. Authorizes posting a merge-ready approval for this PR."
            ),
            "warning": "",
            "details": [
                {"label": "Repository", "value": repo},
                {"label": "Action", "value": action},
                {"label": "Target", "value": target_desc},
            ],
            "strip_summary": sanitize(f"Merge-Ready — {repo} {pr_label}", max_len=90),
        }

    # 5. ADE context-window exception <id>: ...
    m = re.match(r"^ADE context-window exception\s+(\S+?):\s*(.+)$", clean_msg)
    if m:
        exc_id, body = m.group(1), m.group(2)
        return {
            "category": "approval_check",
            "badge": "APPROVAL CHECK · CONTEXT WINDOW",
            "accent": "purple",
            "title": f"Approve Context-Window Exception ({exc_id})",
            "explanation": (
                "Touch ID verification only — runs /usr/bin/printf and makes no root "
                "system changes. Authorizes one successor agent to use a larger context window."
            ),
            "warning": "",
            "details": [{"label": "Exception", "value": body}],
            "strip_summary": sanitize(f"Context Exception {exc_id}", max_len=90),
        }

    # 6. Generic /usr/bin/printf or /usr/bin/true Touch ID check
    details: list[dict[str, str]] = []
    if clean_msg:
        details.append({"label": "Request", "value": clean_msg})
    return {
        "category": "approval_check",
        "badge": "APPROVAL CHECK",
        "accent": "blue",
        "title": "Confirm Action with Touch ID",
        "explanation": (
            f"Touch ID verification only — runs {prog} and makes no root system changes."
        ),
        "warning": "",
        "details": details,
        "strip_summary": sanitize(clean_msg or f"Touch ID check ({os.path.basename(prog)})", max_len=90),
    }


def _describe_root_command(
    eff_argv: list[str], home: str, window_deny_reason: str
) -> dict[str, Any]:
    """Generate a plain-English summary and severity for a real root command."""
    if not eff_argv:
        return {
            "category": "root_command",
            "badge": "RUN AS ROOT",
            "accent": "amber",
            "title": "Run Command as Root",
            "explanation": "Executes the command below with root (administrator) privileges after Touch ID.",
            "warning": "",
            "details": [],
            "strip_summary": "Run command as root",
        }

    prog_raw = eff_argv[0]
    prog_base = os.path.basename(prog_raw)
    args = eff_argv[1:]

    # Determine sensitivity
    sensitive = prog_base in _SENSITIVE_PROGS
    if prog_base in _SHELL_INTERPRETERS and any(a == "-c" for a in args):
        sensitive = True
    if any(
        a.startswith(pref)
        for a in eff_argv
        for pref in _SENSITIVE_PATH_PREFIXES
    ):
        sensitive = True
    if window_deny_reason and any(
        w in window_deny_reason.lower()
        for w in ("denylist", "protected", "persistence", "setuid", "writable")
    ):
        sensitive = True

    # Build readable title + explanation
    title = f"Run {prog_base} as Root"
    explanation = (
        "Executes the command below with root (administrator) privileges after Touch ID."
    )
    details: list[dict[str, str]] = []

    if prog_base == "install" and len(args) >= 2:
        dst = short_path(args[-1], home)
        src = os.path.basename(args[-2])
        title = f"Install {src} as Root"
        explanation = f"Installs {src} to {dst} with root permissions after Touch ID."
        details.append({"label": "Destination", "value": dst, "tooltip": args[-1]})
    elif prog_base == "launchctl" and args:
        verb = args[0]
        target = " ".join(args[1:3])
        title = f"Manage System Service (launchctl {verb})"
        explanation = (
            f"Runs launchctl {verb} as root to manage a macOS LaunchDaemon/service."
        )
        if target:
            details.append({"label": "Service", "value": sanitize(target, max_len=140)})
    elif prog_base in ("rm", "srm"):
        targets = [short_path(a, home) for a in args if not a.startswith("-")]
        title = "Delete Files as Root"
        explanation = (
            "Permanently deletes the target path(s) as root after Touch ID. "
            "Verify the exact command below carefully before allowing."
        )
        if targets:
            details.append({"label": "Paths", "value": sanitize(", ".join(targets[:4]), max_len=160)})
    elif prog_base in ("cp", "mv") and len(args) >= 2:
        verb_w = "Copy" if prog_base == "cp" else "Move"
        dst = short_path(args[-1], home)
        title = f"{verb_w} Files as Root"
        explanation = f"{verb_w}s files to {dst} with root privileges after Touch ID."
        details.append({"label": "Destination", "value": dst, "tooltip": args[-1]})
    elif prog_base in ("chown", "chmod", "chgrp"):
        title = f"Change File Ownership/Permissions ({prog_base})"
        explanation = f"Modifies ownership or permissions with {prog_base} as root after Touch ID."
    elif prog_base == "route":
        title = "Modify Network Routing Table"
        explanation = "Modifies the macOS kernel routing table as root after Touch ID."
    elif prog_base == "pmset":
        title = "Change macOS Power Settings (pmset)"
        explanation = "Updates system power management settings via pmset as root after Touch ID."
    elif prog_base == "sudo-secretspec":
        sub = args[0] if args else ""
        title = f"Run sudo-secretspec {sub}".strip()
        explanation = "Runs the privileged sudo-secretspec management command as root after Touch ID."
    elif prog_base == "sqlite3" and args:
        db = short_path(args[0], home)
        title = "Access SQLite Database as Root"
        explanation = f"Opens {db} with root privileges via sqlite3 after Touch ID."
        details.append({"label": "Database", "value": db, "tooltip": args[0]})
    elif prog_base == "su":
        title = "Switch User (su) as Root"
        explanation = "Runs a command as another system user via su after Touch ID."
    elif prog_base in _SHELL_INTERPRETERS:
        if any(a == "-c" for a in args):
            title = f"Run Inline Shell Script ({prog_base} -c)"
            explanation = (
                f"Executes an inline {prog_base} script as root after Touch ID. "
                "Inspect the exact script below before allowing."
            )
        elif args:
            script = short_path(args[0], home)
            title = f"Run Shell Script ({os.path.basename(args[0])})"
            explanation = f"Executes {script} as root after Touch ID."
            details.append({"label": "Script", "value": script, "tooltip": args[0]})
    elif prog_base in _CODE_INTERPRETERS or prog_base.startswith("python3."):
        if any(a == "-c" for a in args):
            title = f"Run Inline Code ({prog_base} -c)"
            explanation = (
                f"Executes inline {prog_base} code as root after Touch ID. "
                "Inspect the exact command below before allowing."
            )
        else:
            scripts = [a for a in args if not a.startswith("-")]
            if scripts:
                script = short_path(scripts[0], home)
                title = f"Run {os.path.basename(scripts[0])} as Root"
                explanation = f"Executes {script} under {prog_base} as root after Touch ID."
                details.append({"label": "Script", "value": script, "tooltip": scripts[0]})
    elif prog_base in _READONLY_PROGS:
        title = f"Inspect Protected Files ({prog_base})"
        explanation = (
            f"Runs {prog_base} as root to read/inspect root-protected files after Touch ID."
        )

    return {
        "category": "critical" if sensitive else "root_command",
        "badge": "SENSITIVE · RUN AS ROOT" if sensitive else "RUN AS ROOT",
        "accent": "red" if sensitive else "amber",
        "title": sanitize(title, max_len=90),
        "explanation": sanitize(explanation, max_len=360),
        "warning": "",
        "details": details,
        "strip_summary": sanitize(title, max_len=90),
    }


def build_payload(
    *,
    argv: list[str],
    cwd: str,
    note: str = "",
    reason: str = "",
    grant_mode: bool = False,
    grant_duration: str = "",
    grant_expires_epoch: int | None = None,
    no_window: bool = False,
    window_open: bool = False,
    window_expires_epoch: int | None = None,
    window_deny_reason: str = "",
    timeout_s: int = 600,
    queue_dir: str = "",
    jev_result_file: str = "",
    parent_pid: int | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Build the complete JSON payload for SudoAskDialog.app."""
    use_env = os.environ if env is None else env
    home = use_env.get("HOME") or os.path.expanduser("~")
    cmd_str = format_command(argv)
    _, eff_argv = _strip_leading_k(argv)

    # 1. Classify the request
    if grant_mode:
        until_str = (
            format_ny_time(grant_expires_epoch)
            if grant_expires_epoch
            else f"+{grant_duration or '8h'}"
        )
        info: dict[str, Any] = {
            "category": "approval_window",
            "badge": "APPROVAL WINDOW",
            "accent": "amber",
            "title": f"Open Root Approval Window ({sanitize(grant_duration or '8h', max_len=16)})",
            "explanation": (
                f"Opens a timed approval window until {until_str}. While open, agents' "
                "non-denylisted sudo-ask commands run as root with no dialog and no "
                "Touch ID. Sensitive/denylisted commands still prompt. Touch ID follows."
            ),
            "warning": sanitize(note, max_len=360) if note else (
                f"OPENS AN APPROVAL WINDOW for {grant_duration or '8h'}: every agent's "
                "sudo-ask then runs as root with NO dialog and NO Touch ID, except "
                "denylisted commands. Touch ID follows."
            ),
            "details": [
                {"label": "Duration", "value": sanitize(grant_duration or "8h", max_len=24)},
                {"label": "Expires", "value": until_str},
            ],
            "strip_summary": f"Open Approval Window ({sanitize(grant_duration or '8h', max_len=16)})",
        }
    elif note and "APPROVAL-WINDOW HELPER" in note:
        info = {
            "category": "critical",
            "badge": "CRITICAL · WINDOW HELPER",
            "accent": "red",
            "title": "Run Approval-Window Helper Directly",
            "explanation": (
                "This invokes the root approval-window helper directly instead of "
                "through sudo-ask --grant. Verify the exact command carefully."
            ),
            "warning": sanitize(note, max_len=360),
            "details": [],
            "strip_summary": "Run Approval-Window Helper Directly",
        }
    elif (
        eff_argv
        and eff_argv[0] in ("/usr/bin/printf", "/usr/bin/true")
    ):
        info = _classify_approval_probe(eff_argv[0], eff_argv[1:], home)
        if note:
            info["warning"] = sanitize(note, max_len=360)
    else:
        info = _describe_root_command(eff_argv, home, window_deny_reason)
        if note:
            info["warning"] = sanitize(note, max_len=360)

    # 2. Explicit caller --reason
    details: list[dict[str, str]] = list(info["details"])
    if reason:
        details.insert(0, {"label": "Caller note", "value": sanitize(reason, max_len=240)})

    # 3. Caller / Agent / Process context
    paseo_provider, paseo_title = resolve_paseo_agent(dict(use_env))
    tool_name, harness_name = (
        inspect_ancestors(parent_pid) if parent_pid and parent_pid > 1 else (None, None)
    )
    who_parts: list[str] = []
    if tool_name:
        who_parts.append(tool_name)
    if paseo_provider and paseo_title:
        who_parts.append(f'{paseo_provider} · "{paseo_title}"')
    elif paseo_title:
        who_parts.append(f'"{paseo_title}"')
    elif paseo_provider:
        who_parts.append(paseo_provider)
    elif harness_name:
        who_parts.append(harness_name)
    if who_parts:
        details.append({"label": "Requested by", "value": sanitize(" · ".join(who_parts), max_len=180)})

    # 4. Working directory + git branch
    cwd_short = short_path(cwd, home)
    branch = git_branch_for_dir(cwd)
    dir_val = f"{cwd_short} ({branch})" if branch else cwd_short
    details.append({"label": "Directory", "value": sanitize(dir_val, max_len=180), "tooltip": cwd})

    # 5. Why is this prompting right now?
    if grant_mode:
        why_prompt = "Opening an approval window always requires confirmation + Touch ID"
    elif no_window:
        why_prompt = "Always prompts (--no-window) · Touch ID follows"
    elif window_open:
        until_txt = (
            f"until {format_ny_time(window_expires_epoch)}"
            if window_expires_epoch
            else "open"
        )
        deny_clean = sanitize(window_deny_reason, max_len=140)
        if deny_clean:
            why_prompt = f"Window {until_txt}, prompted: {deny_clean} · Touch ID follows"
        else:
            why_prompt = f"Window {until_txt}, command not covered · Touch ID follows"
    else:
        why_prompt = "No approval window open · Touch ID follows"
    details.append({"label": "Why prompting", "value": sanitize(why_prompt, max_len=200)})

    # Cap verbatim display at 16 KiB to avoid pathological memory use, never 700 chars!
    cmd_truncated = False
    if len(cmd_str) > 16384:
        cmd_str = cmd_str[:16384] + f" ... [truncated, {len(cmd_str)} chars]"
        cmd_truncated = True

    return {
        "category": info["category"],
        "badge": info["badge"],
        "accent": info["accent"],
        "title": info["title"],
        "explanation": info["explanation"],
        "warning": info["warning"],
        "details": details,
        "command": cmd_str,
        "command_truncated": cmd_truncated,
        "strip_summary": info["strip_summary"],
        "timeout_s": max(1, int(timeout_s)),
        "queue_dir": queue_dir,
        "jev_result_file": jev_result_file or None,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sudo_ask_context.py")
    ap.add_argument("--cwd", default=os.getcwd())
    ap.add_argument("--note", default="")
    ap.add_argument("--reason", default="")
    ap.add_argument("--grant-mode", action="store_true")
    ap.add_argument("--grant-duration", default="")
    ap.add_argument("--grant-expires-epoch", type=int, default=0)
    ap.add_argument("--no-window", action="store_true")
    ap.add_argument("--window-open", action="store_true")
    ap.add_argument("--window-expires-epoch", type=int, default=0)
    ap.add_argument("--window-deny-reason", default="")
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--queue-dir", default="")
    ap.add_argument("--jev-result-file", default="")
    ap.add_argument("--parent-pid", type=int, default=0)
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args(argv)
    cmd = a.cmd[1:] if a.cmd and a.cmd[0] == "--" else a.cmd
    payload = build_payload(
        argv=cmd,
        cwd=a.cwd,
        note=a.note,
        reason=a.reason,
        grant_mode=a.grant_mode,
        grant_duration=a.grant_duration,
        grant_expires_epoch=a.grant_expires_epoch or None,
        no_window=a.no_window,
        window_open=a.window_open,
        window_expires_epoch=a.window_expires_epoch or None,
        window_deny_reason=a.window_deny_reason,
        timeout_s=a.timeout,
        queue_dir=a.queue_dir,
        jev_result_file=a.jev_result_file,
        parent_pid=a.parent_pid or os.getppid(),
    )
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
