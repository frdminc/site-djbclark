### Added

- ops(site_agents): add age- and `lsof`-guarded `tmpdir-media-clean` script (`roles/site_agents/files/tmpdir-media-clean`), scheduled daily via Jobber (`04:15`) and called from `hibernate-disk-check` Tier 1 low-disk reclaim, to prevent orphaned `$TMPDIR` tool/media temp directories from silently exhausting SSD space (#370)

### Removed

- ops(superbrain): retire remaining SuperBrain references in `site-public-djbclark` (`roles/site_agents/defaults/main.yml` `sqlite-vacuum` list, `registry/ports.yml` port `5001` dropped and `8443` renamed to `tailscale-mcp-funnel`, `config/autorename-workspaces.conf`, `tools/s-farm/layout.conf`, and `roles/site_agents/README.md`) (#370)
