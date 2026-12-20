{ ... }:

# Fleet SSH host trust for vps-hub's own ssh client (2026-12-20).
# vps-hub reached `mac` with "Host key verification failed" because nothing
# declared its host key here; the Macs get theirs from stayturgid's Ansible
# (control_node agents.yml), which never covered this NixOS host.
# Keys verified before adding: mac's matches the key bigmac already trusts,
# bigmac's matches the entry vps-hub already had. Host names only (no tailnet
# addresses in this public repo). Host public keys are public by design.
{
  programs.ssh.knownHosts = {
    mac = {
      hostNames = [ "mac" ];
      publicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILmrTa3b0WUDUVXjkVEQoTCaemgCowOYlTBHHO5g21UF";
    };
    bigmac = {
      hostNames = [ "bigmac" ];
      publicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIENrcvjMpsN3wuhMWka554uJhQoCBbdFj8n+ur/jzG2n";
    };
    # The fleet host-certificate CA (same @cert-authority line stayturgid
    # installs on the Macs), so hosts presenting a stayturgid-ca host cert
    # verify without a per-host pin.
    stayturgid-ca = {
      certAuthority = true;
      hostNames = [ "*" ];
      publicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGEO6YjiXDa8Z1Jop4XnQoUDhULk9Eh4ZtcYZ9+QJ2mR";
    };
  };
}
