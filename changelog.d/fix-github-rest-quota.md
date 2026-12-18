### Fixed

- `bin/fleet_watch_upstream_release.py`: switch upstream tag discovery to `git ls-remote --tags --refs` (0 REST calls), fetch releases page 1 only with `ETag`/`If-None-Match` (`304 Not Modified` free) and only when unseen tags appear, skip non-conforming upstream tag names (such as `_gh-attach-assets` / `__sso_probe__`) instead of trapping repos in 5-minute retry storms, and add per-repo exponential backoff plus immediate sweep pause on budget hold (#366).
- `bin/fleet_watch_prs.py`: add `ETag`/`If-None-Match` (`304` free) to repository security advisory fetches and exponential retry backoff in `--scheduled` mode (including HTTP 403/404/429 backoff) (#366).
- `bin/fleet-watch`: switch `repo()` status lookups from two REST endpoints to a single GraphQL query (0 REST calls) with failure backoff (#366).
