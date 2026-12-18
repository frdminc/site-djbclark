### Fixed

- ci(track-issue-activity): replace the per-issue GitHub Actions matrix (which exceeded the 256-job cap at 302 tracked issues and used unauthenticated REST `curl`) with a single-job batched GraphQL sweep (`.github/scripts/track_issue_activity.py`) and one shared state cache (#371)
- ci(sync-tracked-issues): replace hardcoded `djbclark/site-djbclark` with `${GITHUB_REPOSITORY}` and push/update a single rolling `auto/track-new-issues` PR branch instead of creating daily duplicate PRs (#371)
