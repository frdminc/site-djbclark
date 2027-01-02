### Fixed

- Resolve the Gradle cache manifest using the upstream release's `v`-prefixed OCI tag while retaining the normalized version and existing provenance checks. Resolve the session-recovery fork comparison from the upstream PR's validated head metadata instead of a stale owner; preserve the existing notification and Cafe opt-out policy.
