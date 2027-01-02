### Fixed

- vps-hub Mailman: the social sign-in logger now uses only logging handlers that exist in the effective settings, preventing a startup failure when NixOS removes the file handler.
