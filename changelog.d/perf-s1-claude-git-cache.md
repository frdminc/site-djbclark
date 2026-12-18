### Changed

- S1 Claude transcript scans resolve each working directory's Git repository once per scan and reuse that result across transcript files. A failed lookup uses the directory-name fallback for the rest of the scan. (#361)
