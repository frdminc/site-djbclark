{
  description = "Reusable macOS configuration for the public site";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/8ffbc60b79e394393670d18a3c9a6b3d72aac6eb";
    nix-darwin.url = "github:nix-darwin/nix-darwin/3e25052b70811deed83a9ac706827c04d653c9d0";
    nix-darwin.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { nix-darwin, ... }:
    let
      example = hostName: system: nix-darwin.lib.darwinSystem {
        modules = [
          ./karabiner.nix
          {
            networking.hostName = hostName;
            nixpkgs.hostPlatform = system;
            system.primaryUser = "admin";
            system.stateVersion = 6;
          }
        ];
      };
    in {
      darwinModules.karabiner = import ./karabiner.nix;
      darwinConfigurations = {
        example-arm = example "example-arm" "aarch64-darwin";
        example-intel = example "example-intel" "x86_64-darwin";
      };
    };
}
