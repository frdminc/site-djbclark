#!/usr/bin/env python3
"""Batched GraphQL checker for third-party GitHub issues and Discussions.

Replaces the per-issue GitHub Actions matrix (which broke once tracked issues
exceeded GitHub's 256-job matrix cap and used unauthenticated curl) with a
single-job batched GraphQL sweep (~50 entries per request).

Reads `.github/tracked-issues.json` and an optional previous state JSON file,
writes the updated state JSON (preserving prior state for any entry whose fetch
failed so transient errors never poison the baseline), and optionally emits
HTML notification chunks suitable for `.github/actions/inbox-send`.
"""

from __future__ import annotations

import argparse
import html
import json
from pathlib import Path
import re
import subprocess
import sys

REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
BATCH_SIZE = 50
TELEGRAM_CHUNK_LIMIT = 3800


def _entry_key(entry: dict) -> str:
    kind = (entry.get("type") or "issue").strip().lower()
    return f"{kind}:{entry['repo']}#{entry['number']}"


def build_graphql_query(batch: list[dict]) -> tuple[str, dict[str, object]]:
    """Build one batched GraphQL query + variable map for up to BATCH_SIZE items."""
    var_decls: list[str] = []
    fields: list[str] = []
    variables: dict[str, object] = {}

    for idx, entry in enumerate(batch):
        repo = str(entry.get("repo", "")).strip()
        if not REPO_RE.fullmatch(repo):
            raise ValueError(f"invalid repo {repo!r}")
        owner, name = repo.split("/", 1)
        number = int(entry["number"])
        if number <= 0:
            raise ValueError(f"invalid issue number {number!r}")
        kind = (entry.get("type") or "issue").strip().lower()
        if kind not in ("issue", "discussion"):
            raise ValueError(f"invalid entry type {kind!r}")

        var_decls.append(f"$o{idx}: String!, $r{idx}: String!, $n{idx}: Int!")
        variables[f"o{idx}"] = owner
        variables[f"r{idx}"] = name
        variables[f"n{idx}"] = number

        if kind == "discussion":
            fields.append(
                f"i{idx}: repository(owner: $o{idx}, name: $r{idx}) {{"
                f" item: discussion(number: $n{idx}) {{"
                f" title closed updatedAt comments {{ totalCount }} }}"
                f" }}"
            )
        else:
            fields.append(
                f"i{idx}: repository(owner: $o{idx}, name: $r{idx}) {{"
                f" item: issueOrPullRequest(number: $n{idx}) {{"
                f" ... on Issue {{ title state updatedAt comments {{ totalCount }} }}"
                f" ... on PullRequest {{"
                f" title state updatedAt comments {{ totalCount }} }}"
                f" }}"
                f" }}"
            )

    query = f"query({', '.join(var_decls)}) {{ {' '.join(fields)} }}"
    return query, variables


def fetch_batch_graphql(batch: list[dict]) -> dict[str, dict]:
    """Run one `gh api graphql` call and return {entry_key: normalized_state}."""
    query, variables = build_graphql_query(batch)
    cmd = ["gh", "api", "graphql", "-f", f"query={query}"]
    for k, v in variables.items():
        if isinstance(v, int):
            cmd.extend(["-F", f"{k}={v}"])
        else:
            cmd.extend(["-f", f"{k}={v}"])

    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
    if not proc.stdout.strip():
        return {}
    try:
        payload = json.loads(proc.stdout)
    except ValueError:
        return {}

    data = payload.get("data")
    if not isinstance(data, dict):
        return {}

    results: dict[str, dict] = {}
    for idx, entry in enumerate(batch):
        repo_obj = data.get(f"i{idx}")
        if not isinstance(repo_obj, dict):
            continue
        item = repo_obj.get("item")
        if not isinstance(item, dict) or not item:
            continue
        kind = (entry.get("type") or "issue").strip().lower()
        if kind == "discussion":
            state = "closed" if item.get("closed") else "open"
        else:
            raw_state = str(item.get("state") or "unknown").lower()
            state = "closed" if raw_state in ("closed", "merged") else raw_state
        comments_obj = item.get("comments")
        if not isinstance(comments_obj, dict) or "totalCount" not in comments_obj:
            continue
        results[_entry_key(entry)] = {
            "state": state,
            "comment_count": int(comments_obj["totalCount"]),
            "updated_at": str(item.get("updatedAt") or ""),
            "title": str(item.get("title") or ""),
        }
    return results


def format_entry_html(
    entry: dict, current: dict, note: str, state_change_note: str
) -> str:
    kind = (entry.get("type") or "issue").strip().lower()
    seg = "discussions" if kind == "discussion" else "issues"
    url = f"https://github.com/{entry['repo']}/{seg}/{entry['number']}"
    repo_esc = html.escape(str(entry["repo"]))
    num_esc = html.escape(str(entry["number"]))
    raw_title = str(current.get("title") or "")
    if len(raw_title) > 200:
        raw_title = raw_title[:197] + "..."
    title_esc = html.escape(raw_title)
    state_esc = html.escape(str(current.get("state") or "unknown"))
    lines = [
        f"🔔 <b>{repo_esc}#{num_esc}</b>",
        f"<b>{title_esc}</b>",
        f"Status: <b>{state_esc}</b>",
    ]
    if note:
        lines.append(f"Comments: {html.escape(note)}")
    if state_change_note:
        lines.append(html.escape(state_change_note))
    lines.append(f'<a href="{html.escape(url, quote=True)}">Open on GitHub</a>')
    return "\n".join(lines)


def pack_messages(blocks: list[str], limit: int = TELEGRAM_CHUNK_LIMIT) -> list[str]:
    """Pack formatted HTML blocks into Telegram-sized messages (<= limit chars)."""
    chunks: list[str] = []
    cur = ""
    sep = "\n\n"
    for block in blocks:
        if not cur:
            cur = block
        elif len(cur) + len(sep) + len(block) <= limit:
            cur = cur + sep + block
        else:
            chunks.append(cur)
            cur = block
    if cur:
        chunks.append(cur)
    return chunks


def run_sweep(
    issues: list[dict],
    prev_state: dict[str, dict],
    *,
    notify_even_if_unchanged: bool = False,
    fetcher=fetch_batch_graphql,
    batch_size: int = BATCH_SIZE,
) -> tuple[dict[str, dict], list[str], bool]:
    """Return (new_state, html_message_chunks, cache_dirty)."""
    fetched: dict[str, dict] = {}
    for i in range(0, len(issues), batch_size):
        batch = issues[i : i + batch_size]
        fetched.update(fetcher(batch))

    new_state: dict[str, dict] = {}
    blocks: list[str] = []
    cache_dirty = False

    for entry in issues:
        key = _entry_key(entry)
        prev = prev_state.get(key)
        cur = fetched.get(key)
        if cur is None:
            # Preserve prior good state on transient fetch error.
            if prev is not None:
                new_state[key] = prev
            continue

        new_state[key] = {
            "comment_count": cur["comment_count"],
            "state": cur["state"],
            "updated_at": cur["updated_at"],
        }

        has_changed = False
        note = ""
        state_change_note = ""
        if prev is None:
            # Cold start: seed baseline without alerting.
            cache_dirty = True
        else:
            old_state = str(prev.get("state") or "")
            old_count = int(prev.get("comment_count", -1))
            if old_state and cur["state"] != old_state:
                has_changed = True
                state_change_note = f"State changed: {old_state} → {cur['state']}"
            if old_count >= 0 and cur["comment_count"] > old_count:
                has_changed = True
                note = f"{cur['comment_count'] - old_count} new comment(s)"
            if has_changed:
                cache_dirty = True

        if has_changed or notify_even_if_unchanged:
            blocks.append(format_entry_html(entry, cur, note, state_change_note))

    return new_state, pack_messages(blocks), cache_dirty


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Check tracked third-party GitHub issues in GraphQL batches."
    )
    parser.add_argument("--tracked", required=True, help="Path to tracked-issues.json")
    parser.add_argument("--state", required=True, help="Path to cached state JSON")
    parser.add_argument(
        "--messages-out",
        required=True,
        help="Path to write JSON array of HTML notification chunks",
    )
    parser.add_argument(
        "--notify-even-if-unchanged",
        action="store_true",
        help="Emit notifications even when no state/comment change occurred",
    )
    args = parser.parse_args(argv)

    tracked_data = json.loads(Path(args.tracked).read_text(encoding="utf-8"))
    issues = tracked_data.get("issue", [])
    state_path = Path(args.state)
    prev_state: dict[str, dict] = {}
    if state_path.is_file():
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                prev_state = loaded
        except ValueError:
            prev_state = {}

    new_state, chunks, cache_dirty = run_sweep(
        issues,
        prev_state,
        notify_even_if_unchanged=args.notify_even_if_unchanged,
    )
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(
        json.dumps(new_state, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )
    Path(args.messages_out).write_text(
        json.dumps(chunks, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(
        f"track-issue-activity: checked {len(issues)} entries, "
        f"cached {len(new_state)}, notifications={len(chunks)}, dirty={cache_dirty}"
    )
    out_env = Path(args.messages_out).with_suffix(".meta.json")
    out_env.write_text(
        json.dumps({"cache_dirty": cache_dirty, "message_count": len(chunks)}) + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
