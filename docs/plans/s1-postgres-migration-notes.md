# S1 evidence store: moving from SQLite to PostgreSQL (design note, not a plan of record)

Status: **notes only**. Nothing here is scheduled. SQLite stays the store until
a concrete need appears (several concurrent writers, network clients, a store
too large for one machine). Written 2026-10-13 after search layout 3 (per-row
zstd `event_text`) shrank `candidates.sqlite3` to about 6.1 GiB; the CAS pack
(`cas-pack/pack.sqlite3`) is about 2.3 GiB. Size and effort figures below are
**estimates, not measurements**.

## 0. If the only goal is "a copy on another server"

Replicate SQLite instead of migrating (Litestream-style WAL shipping, or a
periodic `VACUUM INTO` plus rsync). That needs no code change and gives a
read-only copy. Choose Postgres only for concurrent writers or network
clients. Caveat: a layout-3 copy can only be searched through `s1_search.py`
(the `event_text` view calls the Python SQL function `s1_unzstd`); plain
`sqlite3` fails on snippets and the view, so a replica host needs this repo's
code, Python and libzstd.

## 1. Where the code touches the store

1. `bin/s1_evidence.py` (`EvidenceStore`): schema, `put_bytes`/`get_bytes`,
   ledger writes, checkpoints, gaps, integrity checks, CAS pack. The adapters
   write only through this class (`s1_<adapter>.py` import `EvidenceStore`,
   2 to 9 references each).
2. `bin/s1_search.py` (`SearchIndex`): the derived index (FTS5, trigram,
   layout 3 view). About 900 lines; the only other place that speaks to the
   store's SQL.
3. `bin/s1_cycle.py`: scheduler; uses lock files and subprocess steps, not SQL.
4. SQLite appearing elsewhere in `bin/s1_*.py` (agy, crush, opencode, Cursor,
   Hermes, cline) is the **source** databases those adapters read. It stays
   SQLite whatever happens to the store.

## 2. Evidence tables: straightforward

Tables: `event`, `conversation_member`, `raw_object`, `attachment`,
`ingest_checkpoint`, `ingest_gap`, `s1_meta`, plus the pack's `obj`,
`dictionary`, `pack_meta`.

1. `event.ingest_lsn INTEGER UNIQUE` becomes a Postgres sequence (or
   `GENERATED ALWAYS AS IDENTITY`); keep the same values on import so
   checkpoints (`committed_lsn`) stay valid.
2. `UNIQUE(producer, source_uri, source_locator)` and the
   `ON CONFLICT (...) DO UPDATE` upserts port as they are. `INSERT OR IGNORE`
   becomes `ON CONFLICT DO NOTHING`; `INSERT OR REPLACE` becomes an explicit
   upsert. Placeholders change from `?` to `%s`/`$n`.
3. CHECK constraints and `ON DELETE CASCADE` foreign keys are valid Postgres.
4. Timestamps are ISO strings today; keep them as `text` for a lossless first
   port, convert to `timestamptz` later if wanted.
5. CAS: `obj(sha, raw_size, data, codec, dict_id)` becomes a table with
   `data bytea`. The bytes are already zstd-compressed by the application, so
   set `STORAGE EXTERNAL` on that column to stop Postgres trying to compress
   them again. The application keeps doing the zstd (dictionary included), so
   stored bytes stay identical and verification is a straight hash compare.
6. `PRAGMA journal_mode/busy_timeout/integrity_check/foreign_key_check` have
   no direct equivalent: replace with connection settings and a verification
   pass (row counts, `raw_sha256` of every object, FK check by query).

## 3. The search layer: the real work

| Today (SQLite) | Postgres |
|---|---|
| FTS5 `event_fts`, external content | `tsvector` column or expression + GIN index |
| trigram: `body LIKE` + `s1_contains` recheck, `detail=none` | `pg_trgm` GIN index; `LIKE`/`ILIKE` use it, and queries under 3 chars still work (slower) |
| `snippet()` | `ts_headline()` |
| bm25 `rank` ordering | `ts_rank`/`ts_rank_cd`; **ordering will differ**, accept "equivalent", not identical |
| layout 3 compressed `event_text` + `s1_unzstd` view | not needed; TOAST compresses `text` (pglz or lz4) |

1. The index is derived state: rebuild it from the evidence on the new server,
   no data migration needed.
2. Test with the same method used for layout 3: pick hundreds of generic
   queries, compare hit sets on events present in both stores (new events make
   raw hit sets differ), compare snippets per event, report any difference.
3. Do not read the SQLite store with `immutable=1` while the scheduler writes
   (gave "database disk image is malformed" in a check script on 2026-10-13).

## 4. Operations that change

1. Scheduler and lock model: SQLite is one writer at a time, enforced by
   `ingest.lock` and `maintenance.lock`. Postgres allows concurrent writers;
   keep the lock files for maintenance, but the "database is locked" failure
   mode (a long write blocking cycle steps) disappears.
2. The adapters read local transcripts on this Mac, so ingest stays local and
   writes over the network. Handle a dropped connection mid-scan with retry;
   checkpoints already make scans resumable.
3. Backup moves to `pg_dump`/WAL archiving; the "APFS clone then swap files"
   migration trick used for layouts 2 and 3 no longer applies.
4. Secrets: the connection string goes through the normal secret tooling,
   never into the repo.

## 5. Rough effort (estimates)

1. Evidence and CAS port plus verification: one to two days of agent time.
2. Search layer rewrite plus equivalence testing: about a week.
3. Cutover under the maintenance lock: about an hour once the new store is
   loaded and verified; keep the SQLite files until a clean week of cycles.

## 6. Keep it portable meanwhile

1. Keep SQL inside `EvidenceStore` and `SearchIndex`; adapters call methods,
   never raw SQL on the store.
2. Prefer standard SQL (`ON CONFLICT` upserts) over SQLite-only forms in new
   code.
3. Keep the CAS bytes application-compressed so they move unchanged.

---

## Audit Addendum (2026-12-20, Refs #243)

- **Audited revision**: `frdminc/site-djbclark` @ `41d7adb1b665eaf023e34283b76f5f440aeb3de3` (`origin/master`).
- **Drift since `c116bc0`**: only `cursor/home-agents.mdc` and `home-agents.md` changed (2 files, +2/-2 lines); zero S1 code changed.
- **Reconciled counts verified at `41d7adb`**:
  - `bin/s1_evidence.py`: **1,404 lines** (not counting trailing EOF newline; `wc -l`).
  - `bin/s1_search.py`: **1,144 lines** (`wc -l`; reconciles an earlier 1,145-line count).
  - `bin/s1_cycle.py`: 0 `sqlite3`/SQL statements (scheduler uses lock files and subprocesses as documented in `§1.3`).
  - **15** adapter files reference `EvidenceStore` (issue `#243` mentions 18); **8** of them execute raw SQL (or `.backup()`) directly on `.db` outside `EvidenceStore` methods.
  - `bin/s1_hermes.py` accesses `store.db` directly at `:327`, `:412` (`store.db.backup(dst)`), and `:571`; lines `:419` and `:443` call `probe.db.execute(...)` on a temporary `EvidenceStore` opened over the backed-up SQLite copy (still bypassing `EvidenceStore` methods).
- **Compared artifacts**: the `2026-10-13` design note above, `bin/s1_evidence.py`, `bin/s1_search.py`, direct `.db` callers across `bin/s1_*.py`, `tests/test_s1_search.py` (`TestTrigramLiterals`), and GitHub issue `#243` (opened `2026-11-01`). Note that `#243` references branch `s1-archive-ugrep`, `ArchiveStore`, and `docs/plans/s1-archive-ugrep.md`, **none of which exist on `41d7adb`**.

### 1. Reconciled Drift Table (`2026-10-13` notes vs `origin/master` @ `41d7adb`)

| Area | Doc Claim (`2026-10-13`) | Actual Code at `41d7adb` | Migration Impact / Fix Required |
|---|---|---|---|
| **Branch / store abstraction** | Mentions only SQLite `EvidenceStore` (`§1`) | `#243` assumes `s1-archive-ugrep` / `ArchiveStore` JSONL.zst files; `41d7adb` still uses SQLite `EvidenceStore` (`candidates.sqlite3` + `cas-pack/pack.sqlite3`). | Reconcile which branch and source format the offline importer `s1_load_pg.py` reads before implementing it. |
| **Adapter SQL isolation** | "`s1_<adapter>.py` import `EvidenceStore`, 2 to 9 references each… adapters call methods, never raw SQL" (`§1.1`, `§6.1`) | **15 adapters** reference `EvidenceStore`, and **8 adapters execute raw SQL directly on `.db`** (`bin/s1_agy.py` has 12 `EvidenceStore` refs; `bin/s1_cursor_ide.py` and `bin/s1_hermes.py` have 10). Direct callers: `bin/s1_agy.py` (`store.db` at `:483,502,1250,1393,1400,1548`), `bin/s1_cline.py` (`:247,387,448,660`), `bin/s1_crush.py` (`:371,581,744`), `bin/s1_cursor_cli.py` (`:222,765`), `bin/s1_cursor_ide.py` (`:353,455,569,599,763`), `bin/s1_cursor_transcripts.py` (`:109,317,324`), `bin/s1_hermes.py` (`store.db` at `:327,412` [`store.db.backup(dst)`], `:571`; `probe.db` on backup copy at `:419,443`), `bin/s1_qwen.py` (`:82,330,341`). `bin/s1_search.py` also accesses `store.db` (`:561,564,570,645,1098,1099,1111,1114`) and `store.pack_db` (`:1098`). | Cannot drop in a `PostgresStore` until missing query helpers (`has_gap`, `event_exists`, `list_checkpoints`, etc.) move onto `EvidenceStore` and SQLite-specific `.backup()` / SQL assumptions are removed. |
| **`bin/s1_search.py` size & tables** | "`SearchIndex`: about 900 lines" (`§1.2`); lists 10 tables in `§2` | `bin/s1_search.py` is **1,144 lines**. Additional objects created by `SearchIndex` / migrations (omitted from `§2`): `event_text`, `event_fts`, `event_trigram`, `search_indexed` (`:165-182`); `s1_text_dict`, `event_text_zstage`, `s1_text_migration` (`:365-374`); layout-3 `event_text_data` (`ALTER TABLE` at `:528`) and `event_text` view (`:532`). | Exclude derived search tables from core evidence import; keep `s1_meta` (`schema_version`) and omit `search_layout` / `search_dict_id` when rebuilding in PostgreSQL. |
| **`ingest_lsn` generation & import** | "becomes a Postgres sequence (or `GENERATED ALWAYS AS IDENTITY`); keep the same values on import" (`§2.1`) | `EvidenceStore._next_lsn()` (`bin/s1_evidence.py:893-897`) runs `SELECT COALESCE(MAX(ingest_lsn), 0) + 1 FROM event`. Safe only under single-writer SQLite; races under concurrent PostgreSQL writers. Also `GENERATED ALWAYS AS IDENTITY` rejects explicit values unless `OVERRIDING SYSTEM VALUE` is specified and does **not** guarantee uniqueness without `UNIQUE` or `PRIMARY KEY` ([PG 19 §5.3](https://www.postgresql.org/docs/current/ddl-identity-columns.html)). | Declare `bigint GENERATED ALWAYS AS IDENTITY` + `UNIQUE`; importer uses `OVERRIDING SYSTEM VALUE` (or `BY DEFAULT`), then calls `setval(pg_get_serial_sequence('event','ingest_lsn'), ...)` (note `setval` is non-transactional — [PG 19 §9.18](https://www.postgresql.org/docs/current/functions-sequence.html)). Replace `_next_lsn()` on PostgreSQL with `DEFAULT` / `RETURNING ingest_lsn`. |
| **`set_checkpoint.committed_lsn`** | "keep the same values on import so checkpoints (`committed_lsn`) stay valid" (`§2.1`) | `set_checkpoint()` (`bin/s1_evidence.py:1030-1062`, specifically `:1039-1041`) records the **global** `SELECT COALESCE(MAX(ingest_lsn), 0) FROM event`, not a per-source LSN. | Valid on PostgreSQL only if `ingest_lsn` values are preserved verbatim during import; document that `committed_lsn` is a global high-water mark. |
| **`event_id` derivation** | Not discussed in `§2` | `derive_event_id()` (`bin/s1_evidence.py:88-99`) joins `(producer, source_uri, source_locator, raw_sha256)` with `_SEP = "\x1f"` (`:55`) and returns the SHA-256 hex digest. | Recompute identically during importer verification and assert equality with source `event_id` (PostgreSQL UTF-8 `text` accepts `\x1f`, unlike `\x00`). |
| **`INSERT OR REPLACE`, `INSERT OR IGNORE`, & `ON CONFLICT`** | "`ON CONFLICT (...) DO UPDATE` upserts port as they are… `INSERT OR REPLACE` becomes explicit upsert" (`§2.2`) | `assign_conversation()` (`bin/s1_evidence.py:1008`) and `bin/s1_search.py` (`:331,427,474,536,540,765`) use `INSERT OR REPLACE`. `put_bytes()` (`bin/s1_evidence.py:628,657`) and `_write_pack_batch()` (`:776`) use `INSERT OR IGNORE`. `put_event()` (`:899-990`) does a check-then-insert (`:941-952`) without conflict arbitration, which races under concurrent PostgreSQL writers. | Use atomic conflict handling in `put_event()` (detect conflict and compare `raw_sha256` to raise `SourceMutated`). Deduplicate conflict keys within every batched `INSERT ... ON CONFLICT DO UPDATE` statement (PostgreSQL errors if one command updates the same row twice — [PG 19 `INSERT`](https://www.postgresql.org/docs/current/sql-insert.html)). |
| **Hash column types (`obj.sha` vs `raw_sha256`)** | "`obj(sha, raw_size, data, codec, dict_id)`… `data bytea`" (`§2.5`) | `obj.sha` in `pack.sqlite3` is a **32-byte `BLOB`** (`CHECK(length(sha)=32)`, `bin/s1_evidence.py:389`), whereas `event.raw_sha256` (`:457`) and `raw_object.sha256` (`:480`) are **64-character lowercase hex `TEXT`**. | Define `obj.sha bytea PRIMARY KEY CHECK (octet_length(sha) = 32)` (or normalize both sides consistently) and join explicitly via `decode(raw_sha256, 'hex')` / `encode(sha, 'hex')`. |
| **CAS `STORAGE EXTERNAL` & `bytea` limit** | "set `STORAGE EXTERNAL` on that column" (`§2.5`) | Omits DDL and TOAST limits: apply via `ALTER TABLE obj ALTER COLUMN data SET STORAGE EXTERNAL` ([PG 19 `ALTER TABLE`](https://www.postgresql.org/docs/current/sql-altertable.html)). TOAST triggers around `2 kB`, max varlena datum size is **1 GB (`2³⁰ − 1` bytes)**, and `EXTERNAL` stores chunks out-of-line without compression so byte-range prefix reads (for `get_bytes_prefix()`) skip unnecessary decompression ([PG 19 §66.2](https://www.postgresql.org/docs/current/storage-toast.html)). | Verify `attstorage = 'e'` in `pg_attribute` post-DDL; enforce `raw_size <= 1 GiB` or chunk larger blobs; benchmark against `EXTENDED` + `lz4` only if storing uncompressed bytes. |
| **Hash verification on read & write** | "verification is a straight hash compare" (`§2.5`) | `raw_for()` (`bin/s1_evidence.py:1077-1093`) checks `sha256_bytes(payload) == row["raw_sha256"]` on every read. **`get_bytes()` (`:663-678`) and `get_bytes_prefix()` (`:680-705`) do NOT verify SHA-256** (they rely on unpack length/frame checks). `put_bytes()` (`:640-655`) silently repairs a corrupt packed object on re-insert. | Offline importer must recompute SHA-256 for every unpacked payload before committing and must not treat `get_bytes()` alone as hash verification. |
| **SQLite-only SQL in `EvidenceStore`** | "`PRAGMA`s have no direct equivalent" (`§2.6`) | Also missed: `newest_by_producer()` (`bin/s1_evidence.py:1255-1288`) uses `INDEXED BY event_ts_idx` and `strftime('%s', ts_utc)` (`:1274-1278`). `snapshot()` (`:1290-1305`) uses `VACUUM INTO ?` (`:1299`) and `self.pack_db.backup(destination_db)` (`:1302`). `stats()` (`:1227-1253`) queries both `raw_object` and `pack_db.obj`. `verify()` (`:1130-1225`) uses SQLite integrity/FK PRAGMAs. | Replace `newest_by_producer()` with `SELECT DISTINCT ON (producer)` + `ts_utc::timestamptz` (or `EXTRACT(EPOCH FROM ...)`). Replace `snapshot()` with `pg_dump`/WAL archiving. |
| **Trigram semantics (`pg_trgm` vs FTS5)** | "`pg_trgm` GIN index; `LIKE`/`ILIKE` use it, and queries under 3 chars still work (slower)" (`§3`) | **Semantic drift:** `bin/s1_search.py` (`_like_pattern` at `:578-588`, `search` trigram branch at `:882-890`) and `tests/test_s1_search.py` (`TestTrigramLiterals` at `:199`) guarantee literal `_` and `%`, Unicode case folding, and punctuation-bearing trigrams (e.g. `"50%"`, `"ops_rel"`). By contrast, **`pg_trgm` ignores non-word (non-alphanumeric) characters**, and patterns with zero extractable trigrams degenerate to a **full-index scan** ([PG 19 Appendix F.37](https://www.postgresql.org/docs/current/pgtrgm.html)). `_` and `%` are `LIKE` wildcards unless escaped with `ESCAPE`. | Document the contract shift: either recheck candidates with escaped `ILIKE` / application containment and handle zero-trigram queries explicitly, or retain `ugrep` for literal punctuation substrings (`#243`). |
| **FTS config, projection & `ts_headline`** | "`tsvector` column or expression + GIN index… `ts_headline()`… `ts_rank`/`ts_rank_cd`" (`§3`) | Omits three details: (1) expression GIN indexes require 2-argument `to_tsvector('english', body)` (1-arg depends on `default_text_search_config` — [PG 19 §12.2](https://www.postgresql.org/docs/current/textsearch-tables.html)); (2) `ts_headline()` is **not** XSS-safe for direct HTML output ([PG 19 §12.3](https://www.postgresql.org/docs/current/textsearch-controls.html)); (3) `bin/s1_search.py` remaps `U+FFFE`/`U+FFFF → U+FFFD` (`_NONCHARACTERS`, `:130`), extracts `_s1_search_text` prefix first in `_project()` (`:601-639`, prefix at `:605-614`), and keeps external-content FTS rows in sync via `_put_text()` (`:799-827`). | Use `GENERATED ALWAYS AS (to_tsvector('simple', ...)) STORED` (or explicit 2-arg config) so queries match index config; preserve `_project()` / `_s1_search_text` extraction before indexing; escape or sanitize `ts_headline()` output if rendered as HTML. |
| **TOAST `lz4` & build requirements** | "TOAST compresses `text` (pglz or lz4)" (`§3`) | `default_toast_compression = lz4` / `COMPRESSION lz4` requires PostgreSQL built with LZ4 ([PG 19 §17.1](https://www.postgresql.org/docs/current/install-requirements.html), [§66.2](https://www.postgresql.org/docs/current/storage-toast.html)). Issue `#243` §5 notes plain per-row lz4 compressed worse than dictionary zstd in the `2026-10-31` study. | Verify `SHOW default_toast_compression;` and benchmark `STORAGE EXTERNAL` (app zstd + dict) vs `EXTENDED`/`lz4` on a representative corpus before locking DDL. |
| **Maintenance / backup / `COPY`** | "Backup moves to `pg_dump`/WAL archiving" (`§4.3`) | `COPY FROM` inserts tuples incrementally; an aborted mid-stream `COPY FROM` leaves dead tuples requiring `VACUUM` ([PG 19 `COPY`](https://www.postgresql.org/docs/current/sql-copy.html)). | Stage bulk loads or batch transactions cleanly; budget `VACUUM` / bloat checks when retrying multi-GB imports. |

### 2. Offline Importer (`s1_load_pg.py`) Acceptance Checklist

#### 2.1 Payload Verification
- [ ] For every `dictionary` row (`id`, `data`, `sha256`): verify `sha256(data) == sha256` before inserting; confirm `active_dictionary_id` in `pack_meta` exists in `dictionary` (when non-zero).
- [ ] For every `obj` row (`sha`, `raw_size`, `data`, `codec`, `dict_id`):
  - Assert `len(sha) == 32` and `codec IN (0, 1)`.
  - Unpack (`codec=0`: assert `len(data) == raw_size`; `codec=1`: decompress with `dict_id` dictionary and assert `len(payload) == raw_size`).
  - Recompute `sha256(payload)` and assert equality with `sha.hex()` (do not rely on `get_bytes()` alone, which skips SHA-256 verification).
  - If loading legacy loose CAS files alongside `pack.sqlite3`, verify `sha256(file_bytes) == filename` before packing/inserting; exit nonzero on mismatch.
- [ ] Verify every `event.raw_sha256` resolves to both `raw_object.sha256` and `obj.sha` (`decode(raw_sha256, 'hex')`) — zero dangling references.
- [ ] Verify `event.raw_size == obj.raw_size` for every event and `raw_object.size == obj.raw_size` for every object.
- [ ] Verify `event.raw_ref == 'cas:' || event.raw_sha256` (or explicitly report legacy deviations).
- [ ] Post-DDL check: confirm `SELECT attstorage FROM pg_attribute WHERE attrelid = 'obj'::regclass AND attname = 'data'` returns `'e'` (`EXTERNAL`) when storing app-compressed zstd bytes.

#### 2.2 Stable Identity (`derive_event_id`)
- [ ] Recompute `derive_event_id(producer, source_uri, source_locator, raw_sha256)` using the ASCII unit separator `"\x1f"` (`bin/s1_evidence.py:55,88-99`) and assert equality with source `event_id`.
- [ ] Preserve `event.ingest_lsn` verbatim via `OVERRIDING SYSTEM VALUE` (or `BY DEFAULT`) — **never** reassign LSNs during import, because `ingest_checkpoint.committed_lsn` and ordering depend on them.
- [ ] Enforce `PRIMARY KEY (event_id)`, `UNIQUE (producer, source_uri, source_locator)`, and `UNIQUE (ingest_lsn)`.
- [ ] Classify conflicts strictly:
  - Same `(producer, source_uri, source_locator)` AND same `raw_sha256` AND same `event_id` → **exact duplicate** (idempotent no-op, increment `skipped_exact`).
  - Same `(producer, source_uri, source_locator)` AND **different** `raw_sha256` → **source mutation** (never overwrite; roll back batch and fail, or quarantine only under an explicit operator flag).
  - Same `ingest_lsn` with different `event_id` → **hard abort** (corrupt or mismatched snapshot).
- [ ] After load completes (and after any retry), advance sequences safely: `setval(pg_get_serial_sequence('event','ingest_lsn'), GREATEST(COALESCE((SELECT MAX(ingest_lsn) FROM event), 0), 1), (SELECT COUNT(*) > 0 FROM event))`, and likewise for `ingest_gap.gap_id`.

#### 2.3 Checkpoints & Gaps
- [ ] Import `ingest_checkpoint` verbatim (`producer`, `source_uri`, `source_fingerprint`, `committed_locator`, `committed_lsn`, `adapter_version`, `updated_at`), preserving `PRIMARY KEY (producer, source_uri)`.
- [ ] Import `ingest_gap` verbatim with explicit `gap_id` (`OVERRIDING SYSTEM VALUE`), preserving `NULL` vs `""` for `from_locator` and `to_locator`.
- [ ] Import `conversation_member` (assert zero dropped orphan `event_id` rows) and `attachment` (assert `event_id` and `sha256` FKs valid).
- [ ] Import `s1_meta` (`schema_version`) and `pack_meta` (`active_dictionary_id`); explicitly **exclude** SQLite search keys (`search_layout`, `search_dict_id`) and staging/migration tables (`event_text_zstage`, `s1_text_migration`).
- [ ] Verify every `ingest_checkpoint.committed_lsn <= MAX(event.ingest_lsn)` (or flag explicitly when a store contains only gaps / zero events).

#### 2.4 Crash / Retry Idempotency
- [ ] Read from a **consistent frozen snapshot** (e.g., `EvidenceStore.snapshot()` output — never a live SQLite DB opened with `immutable=1`, per `§3.3`). Record source snapshot SHA-256 in an import state table/file.
- [ ] Load in dependency order inside bounded atomic transactions (e.g., 1,000 rows/batch): `dictionary` → `pack_meta` → `obj` → `raw_object` → `event` → `conversation_member` / `attachment` → `ingest_gap` → `ingest_checkpoint` → `s1_meta`.
- [ ] Commit `obj` before `event` to preserve S1's CAS-before-event crash invariant: a crash between them leaves harmless unreferenced `obj` rows skipped via `ON CONFLICT (sha) DO NOTHING` on retry.
- [ ] Deduplicate conflict keys inside each batch before running `INSERT ... ON CONFLICT DO UPDATE`.
- [ ] Persist per-table progress cursor (`last_id` / `last_ingest_lsn`) atomically in the same transaction as target rows.
- [ ] On retry after crash or disconnect: verify the source snapshot SHA-256 still matches the interrupted run (refuse mixing snapshots without explicit `--reset`) and resume from the cursor (replaying the boundary/failed batch is safe under `ON CONFLICT`).
- [ ] If bulk-loading with `COPY FROM`, load into an unindexed staging table or run `VACUUM` after aborted large `COPY` runs to reclaim dead tuples ([PG 19 `COPY`](https://www.postgresql.org/docs/current/sql-copy.html)).
- [ ] Do not run live `bin/s1_cycle.py` writers against PostgreSQL until the completion receipt is written and verified (hold `maintenance.lock` during cutover).

#### 2.5 Completion Receipt
- [ ] Emit an immutable JSON receipt (stdout + archived file + optional `import_receipt` row) containing:
  - `importer_version`, `git_sha`, `source_snapshot_path`, `source_snapshot_sha256`, `started_at`, `completed_at`, `retry_count`
  - Per-table `source_count`, `target_count`, `inserted`, `skipped_exact`, `conflicts_mutated` (`0` required for `healthy: true`)
  - Aggregate invariants: `sum_raw_size_source == sum_raw_size_target`, `min_ingest_lsn`, `max_ingest_lsn`, `distinct_producers`, `distinct_conversations`
  - Payload verification counts: `obj_verified_full` (or sample count + seed if `--sample`), `obj_mismatched: 0`, `event_hash_mismatched: 0`, `dangling_raw_refs: 0`, `fk_orphans: 0`
  - Schema/sequence checks: `obj_data_attstorage == "e"`, `event_ingest_lsn_seq_last >= max_ingest_lsn`, `ingest_gap_id_seq_last >= max_gap_id`
  - `healthy: true` only when every check above passes.

### 3. Worked Synthetic Retry Example

*(Synthetic example only — no live store data.)*

Suppose a consistent SQLite snapshot (`sha256: snap9a...`) holds:
- 1 `dictionary` (`id=1`), 1 `pack_meta` (`active_dictionary_id='1'`)
- 5 `event` rows (`ingest_lsn` `101–105`, `raw_sha256` = `h1..h5`, `obj` rows `o1..o5`)
- 1 `ingest_gap` (`gap_id=7`, `from_locator=NULL`, `to_locator='4096:4486#12'`)
- 1 `ingest_checkpoint` (`producer='claude-code'`, `source_uri='file:///a.jsonl'`, `committed_lsn=105`)

**Batch size = 2**, **Run 1** (clean start):
1. Pre-flight loads `dictionary(1)` and `pack_meta('active_dictionary_id'='1')`, verifying `sha256(dict.data) == dict.sha256`.
2. Batch 1 (`lsn 101–102`): unpacks and verifies `o1, o2`, recomputes `derive_event_id` for `e1, e2`, inserts `o1, o2`, `raw_object(h1, h2)`, `event(101, 102)` (`OVERRIDING SYSTEM VALUE`), `conversation_member`, and updates `import_state.last_lsn = 102`. **COMMIT #1 succeeds.**
3. Batch 2 (`lsn 103–104`): commits `obj` rows `o3, o4` (`COMMIT #2a` succeeds). While inserting `event(103, 104)` in `txn #2b`, **network drops / process killed**.
   - Post-crash DB state: `dictionary(1)`, `obj = {o1, o2, o3, o4}` (unreferenced `o3, o4` are harmless), `raw_object = {h1, h2}`, `event = {101, 102}`, `import_state.last_lsn = 102`, `ingest_gap = {}`, `ingest_checkpoint = {}`.

**Run 2** (operator reruns the same command against `snap9a...`):
1. Verifies `import_state.source_snapshot_sha256 == snap9a...` and reads `last_lsn = 102`.
2. Replays **overlapping boundary Batch 2a** (`lsn 102–104`):
   - `o2, o3, o4` → `ON CONFLICT (sha) DO NOTHING` (`0` inserted, `3` skipped).
   - `e2 (lsn 102)` → matches existing `(producer, source_uri, source_locator)` and `raw_sha256 == h2` → `skipped_exact += 1`.
   - *(Mutation safety probe)* If a corrupted replay supplied `e2'` with identical coordinates and `raw_sha256 = h2_bad != h2`, conflict checking increments `conflicts_mutated = 1`, **rolls back the batch**, and exits `1` instead of overwriting `e2`.
   - `e3 (103), e4 (104)` insert cleanly; `import_state.last_lsn = 104`. **COMMIT succeeds.**
3. Batch 3 (`lsn 105`): inserts `o5`, `raw_object(h5)`, `event(105)`, `import_state.last_lsn = 105`. **COMMIT succeeds.**
4. Loads `ingest_gap(gap_id=7)` (`OVERRIDING SYSTEM VALUE`), `ingest_checkpoint(committed_lsn=105)`, `s1_meta(schema_version='1')`. **COMMIT succeeds.**
5. Runs `setval` for `event.ingest_lsn` (`105, true`) and `ingest_gap.gap_id` (`7, true`).
6. Runs post-load verification and emits the completion receipt:

```json
{
  "importer_version": "s1-load-pg-1",
  "source_snapshot_sha256": "snap9a...",
  "retry_count": 1,
  "tables": {
    "dictionary": {"source": 1, "target": 1, "inserted": 1, "skipped_exact": 0},
    "obj": {"source": 5, "target": 5, "inserted": 5, "skipped_exact": 3},
    "event": {"source": 5, "target": 5, "inserted": 5, "skipped_exact": 1, "conflicts_mutated": 0},
    "ingest_gap": {"source": 1, "target": 1, "inserted": 1, "skipped_exact": 0},
    "ingest_checkpoint": {"source": 1, "target": 1, "inserted": 1, "skipped_exact": 0}
  },
  "invariants": {
    "min_ingest_lsn": 101,
    "max_ingest_lsn": 105,
    "obj_mismatched": 0,
    "event_hash_mismatched": 0,
    "dangling_raw_refs": 0,
    "fk_orphans": 0,
    "obj_data_attstorage": "e",
    "event_ingest_lsn_seq_last": 105,
    "ingest_gap_id_seq_last": 7
  },
  "healthy": true
}
```

### 4. Official PostgreSQL 19 Documentation Citations (`current`, released 2026-11-19)

1. **§5.3 Identity Columns** (`GENERATED ALWAYS AS IDENTITY`, `OVERRIDING SYSTEM VALUE`, uniqueness requires `UNIQUE`/`PRIMARY KEY`): https://www.postgresql.org/docs/current/ddl-identity-columns.html
2. **§9.18 Sequence Manipulation Functions** (`setval` non-transactional visibility and crash semantics): https://www.postgresql.org/docs/current/functions-sequence.html
3. **`INSERT` (`ON CONFLICT`)** (arbiter indexes, single-row-once rule in `ON CONFLICT DO UPDATE`): https://www.postgresql.org/docs/current/sql-insert.html
4. **`ALTER TABLE`** (`SET STORAGE { PLAIN | EXTERNAL | EXTENDED | MAIN | DEFAULT }`): https://www.postgresql.org/docs/current/sql-altertable.html
5. **§66.2 TOAST** (`TOAST_TUPLE_THRESHOLD`, ~2 kB chunks, 1 GB varlena limit, `EXTERNAL` uncompressed prefix optimization, `default_toast_compression` / `COMPRESSION`): https://www.postgresql.org/docs/current/storage-toast.html
6. **`COPY`** (failed `COPY FROM` leaves dead tuples requiring `VACUUM`): https://www.postgresql.org/docs/current/sql-copy.html
7. **Appendix F.37 `pg_trgm`** (ignores non-alphanumerics; zero-trigram patterns degenerate to full-index scan; `LIKE`/`ILIKE` GIN support): https://www.postgresql.org/docs/current/pgtrgm.html
8. **§12.2 Tables and Indexes** (2-arg `to_tsvector` for expression GIN indexes vs `GENERATED ALWAYS AS ... STORED`): https://www.postgresql.org/docs/current/textsearch-tables.html
9. **§12.3 Controlling Text Search** (`websearch_to_tsquery`, `ts_rank_cd`, `ts_headline` non-XSS-safe warning): https://www.postgresql.org/docs/current/textsearch-controls.html
10. **§17.1 Requirements** (LZ4 build requirement for `default_toast_compression` and `wal_compression`; Zstandard for `wal_compression`): https://www.postgresql.org/docs/current/install-requirements.html
