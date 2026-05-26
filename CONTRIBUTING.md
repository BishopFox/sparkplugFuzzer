# Contributing

Thanks for your interest in improving the Sparkplug B MQTT Security Fuzzer. This document
explains how to report issues, propose changes, and set up a development environment.

## Reporting a security issue

**Do not open a public issue for security problems in the tool itself.** Follow the
private disclosure process in [SECURITY.md](SECURITY.md) instead.

## Reporting bugs and requesting features

Use [GitHub Issues](https://github.com/BishopFox/sparkplugFuzzer/issues) for bug reports
and feature requests. A good bug report includes:

- What you ran (target broker, full command line, relevant environment variables)
- What you expected to happen and what actually happened
- Affected version (`python3 sparkplug-fuzzer.py --version` or the commit SHA)
- Sample output or log excerpts where applicable

## Development setup

The fuzzer is a single Python script with a small test suite. To work on it:

```bash
git clone https://github.com/BishopFox/sparkplugFuzzer.git
cd sparkplugFuzzer

python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
```

Run the test suite before submitting changes:

```bash
pytest
```

## Pull requests

1. Fork the repository and create a topic branch off `main`.
2. Keep changes focused; unrelated fixes belong in separate PRs.
3. Add or update tests under `tests/` for any behavior change.
4. Ensure `pytest` passes locally.
5. Write a clear PR description explaining the motivation and the change.

By submitting a pull request, you agree that your contribution is licensed under the
[MIT License](LICENSE) that covers this project.

## Responsible use

This tool sends malformed and protocol-violating traffic to MQTT brokers, which commonly
sit in OT/ICS environments. Only test systems you own or have explicit written
authorization to test. See the **Responsible Use** section of the [README](README.md).
