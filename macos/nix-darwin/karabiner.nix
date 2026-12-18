{ config, lib, ... }:
{
  homebrew = {
    enable = true;
    casks = [ "karabiner-elements" ];
    onActivation = {
      autoUpdate = lib.mkDefault false;
      cleanup = lib.mkDefault "none";
      upgrade = lib.mkDefault false;
    };
  };

  assertions = [
    {
      assertion = !config.system.keyboard.enableKeyMapping && config.system.keyboard.userKeyMapping == [ ];
      message = "Karabiner-Elements owns key remapping. Disable nix-darwin native key mapping on this host.";
    }
  ];
}
