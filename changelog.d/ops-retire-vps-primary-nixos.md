### Removed

- nixos: retire `vps-primary` from `nixos/flake.nix` (and `nixos/vps-primary/`), switch the `google-home-leg` default-off check to a minimal module evaluation, drop `vps-primary` targets/defaults from `nixos-ade-nats.yml`, `export-closure.py`, and `google-proxy.nix`, and point `nixos-cfengine-build.yml`, `tendcf-consent.yml`, `.github/scripts/tendcf-consent/`, and `docs/tendcf-consent.md` at `vps-hub` (#319)
