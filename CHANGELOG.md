# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `--extra-string-payloads <FILE>` flag: append a user-supplied corpus of string-injection payloads (one per line, UTF-8) to the built-in `STRING_FUZZ_VALUES`. Use case: second-order injection corpora aimed at downstream consumers — Shellshock, Log4j JNDI, custom SSTI, regex-bypass strings, engagement-specific lists. Built-ins are preserved; the file extends them. Hard caps: 10 MB / 10,000 payloads.
- 9 pytest cases for the new loader (`tests/test_extra_string_payloads.py`): blank-line drop, whitespace preservation, missing-file / invalid-UTF-8 errors, file-size and payload-count caps, `~` expansion, and a Shellshock + Log4j sanity check.
- README "Custom string corpora" section with a worked Shellshock / Log4j JNDI example.
- `LICENSE` (MIT)
- `NOTICE` file attributing Eclipse Tahu (Apache-2.0) per §4(d)
- `SECURITY.md` with disclosure contact and scope
- "Responsible Use" callout in `README.md`
- README "License" and "Third-Party" sections

### Changed

- README air-gapped setup example uses `~/tahu` instead of an OS-specific path
- `STRING_FUZZ_VALUES` now has an explanatory header comment clarifying these payloads are transmitted over MQTT (not exec'd locally)

### Removed

- Internal-project attribution comment from `FuzzLogger` docstring

## [0.2] — 2026-05-06

### Added

- `--setup` flag automating `pip install`, Tahu clone, and protobuf compile
- `--tahu-path` for air-gapped installs from a pre-staged Tahu directory
- `--output-dir` with per-run directory layout (`./sparkplug-runs/<UTC-ts>_<host>/`)
- `--tls`, `--cafile`, `--insecure` TLS options (default port becomes 8883 with `--tls`)
- `MQTT_USERNAME` / `MQTT_PASSWORD` env vars; `-P -` reads password from stdin without echo
- `--probe-anon-write` to confirm whether the broker accepts unauthenticated PUBLISH
- pytest harness with 23 tests covering `FuzzLogger`, topic helpers, output paths, and `--tahu-path` validation
- README options table, version flag, flower-box header

### Changed

- `FuzzLogger` timestamps now UTC with `Z` suffix at second resolution (was microsecond, local TZ)
- `paho.mqtt` transport logger throttled to WARNING by default; scales with `-v` / `-vv`
- Deprecated `datetime.utcnow()` calls replaced with timezone-aware UTC

### Fixed

- Handler guard prevents duplicate logging when `setupLogging` is re-invoked
- Several review findings from internal code review: log bloat, deprecation warnings, TLS hardening

## [0.1] — 2026-04-16

### Added

- Initial public-prep version: 12 fuzz categories (~635 test cases)
- Network discovery (`DeviceTracker`)
- Spoofed birth/death and NCMD/DCMD targeting against discovered devices
- JSON-lines output (`sparkplug_fuzz.jsonl`) with TX / RX / EVENT records
- Auto-reconnect with NBIRTH/DBIRTH re-establishment
- Self-echo filtering, publish-error counter, STATE topic decode fix

[Unreleased]: https://github.com/BishopFox/sparkplugFuzzer/compare/v0.2...HEAD
[0.2]: https://github.com/BishopFox/sparkplugFuzzer/releases/tag/v0.2
[0.1]: https://github.com/BishopFox/sparkplugFuzzer/releases/tag/v0.1
