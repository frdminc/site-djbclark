### Security

- vps-hub Mailman: a Google or Yahoo sign-in can no longer enter, or attach to, a web account that only lists the same address as unconfirmed while it is verified under another one. The unconfirmed address is removed from that account (logged by user id) and the owner of the address gets their own account. Explicit "connect account" no longer matches other users by email (`nixos/vps-hub/mailman.nix`, `nixos/vps-hub/mailman/social-login/`). Not deployed.
