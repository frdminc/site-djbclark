### Changed

- `sudo-ask-granted` denylist: `/usr/local/lib/security`, `/private/etc/u2f_mappings` and `/usr/local/etc/u2f_mappings` are protected paths, and `sc_auth` and `pamu2fcfg` are denied programs, so an open approval window cannot add a second sudo factor or swap a PAM module (`roles/sudo_ask_grant/files/sudo-ask-granted`, `tests/test_sudo_ask_grant.py`) (#360).
