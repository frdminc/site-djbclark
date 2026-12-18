# Shared nix-darwin flake

This flake exports `darwinModules.karabiner`. Import it alongside the
owner's host modules to install the `karabiner-elements` Homebrew cask and
reserve key remapping for Karabiner. The module leaves native keyboard
configuration alone and rejects a configuration that also declares native
remapping. Homebrew cleanup, updates and upgrades default to off.

The two public configurations are evaluation fixtures for Apple Silicon and
Intel. They use synthetic identities and carry no owner settings. For
example, this command evaluates the cask declaration without activation.

```sh
nix eval --json --no-update-lock-file --no-write-lock-file 'path:./macos/nix-darwin#darwinConfigurations.example-arm.config.homebrew.casks'
```

## Compose a private host configuration

Pin the public site flake to a reviewed commit and follow its nix-darwin
input from the private flake. Keep real host names, users, local paths and
preferences in the private configuration. The public flake follows the
nix-darwin and nixpkgs pins verified in the
[tendcf disposable Mac spike](https://github.com/frdminc/tendcf/blob/d33305f469e248feee68138f6384b2df45ddb6eb/docs/architecture/nix-darwin-target-spike.md).

```nix
{
  inputs.site.url = "github:djbclark/site-djbclark/REVIEWED_COMMIT?dir=macos/nix-darwin";
  inputs.nix-darwin.follows = "site/nix-darwin";

  outputs = { nix-darwin, site, ... }: {
    darwinConfigurations.example = nix-darwin.lib.darwinSystem {
      modules = [ site.darwinModules.karabiner ./owner-host.nix ];
    };
  };
}
```

Give each private host its own `nixpkgs.hostPlatform`, `system.primaryUser`
and `system.stateVersion`, plus the settings to migrate. Share common
`system.defaults` across hosts and put hardware-specific entries in their
overlays. Build the explicitly selected configuration for inspection before
any operator-approved `darwin-rebuild switch`.

## Karabiner configuration

Keep the existing Mac's `~/.config/karabiner/karabiner.json` in place. Review
any export for personal data, commands, paths, identifiers and private app
rules. The owner supplies the real export and per-device overrides separately
as a private file outside every flake input and the Nix store. Keep any
credentials in SecretSpec.

On the receiving Mac, verify that native remapping is empty and that the
device selectors match. Preserve the rescue profile for recovery. Rehearse
installing the owner-provided file as the login user with a backup on a
disposable Mac. Check that Karabiner reloads the file and can recover from
the backup before requesting approval to enroll a real Mac. See the upstream
[configuration file guide](https://karabiner-elements.pqrs.org/docs/manual/misc/configuration-file-path/).
