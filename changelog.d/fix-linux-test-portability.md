### Fixed
- `bin/fleet-watch`: the unix-socket HTTP opener no longer fails with `OSError: [Errno 9] Bad file descriptor` ("daemon unreachable: OSError") on Python 3.11+, where `http.client` really closes the socket once the body is complete (#355)
- `tests/test_watchdogd.py`: the role-template test now parses each `{% if %}` branch of `funnel.toml.j2` instead of the raw Jinja tags (#355)
- `tests/test_fleet_watch_prs.py`: the deep-JSON `watch.d` check no longer assumes a 5000-level document raises `RecursionError`; it accepts the safe skip whichever Python runs it (#355)
- `tests/test_host_updates.py` and `tests/test_sudo_ask_grant.py`: skip macOS-only tests (Homebrew `g*` coreutils, defaults, diskutil, dscl, launchctl) off macOS so `just test` is clean on Linux (#355)
