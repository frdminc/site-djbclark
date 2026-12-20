### Fixed

- vps-hub declares fleet SSH host trust (`mac`, `bigmac` and the `stayturgid-ca` cert authority) in `programs.ssh.knownHosts`, so its ssh client reaches `mac` without "Host key verification failed".
