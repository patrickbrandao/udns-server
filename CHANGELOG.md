# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/). Versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added

- Initial specifications, decisions and plan.
- `udns-server version` command, showing version, commit and platform as text or JSON (`--json`).
- Web interface skeleton, embedded in the binary: navigation, light and dark themes, overview and "page not found".
- Configuration from a YAML file and `UDNS_*` variables, with secrets from files and validation that says where
  and why; commented example in `deploy/examples/config.yaml`.
