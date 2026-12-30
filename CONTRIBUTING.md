# Contributing

Keep examples fictional and redistributable. Use public names, synthetic weights
and inert fixtures. Never commit secrets, customer data or proprietary models.
Report security issues through [SECURITY.md](SECURITY.md).

## Local checks

```bash
python3 -m unittest discover -s tests -v
python3 -m releasekit check
python3 -m releasekit --out out/rehearsal demo
python3 -m releasekit verify --demo out/rehearsal/demo/bundle/*.zip
```

Python 3.11+ and Git are enough for the offline suite. It uses temporary local
Git repositories and synthetic scanner reports. Run the live scan separately
before merging scanner or inventory changes. Use a fresh output directory on
subsequent runs. See [GitHub setup](docs/github.md) for schema checks.

## Review expectations

- Explain which release decision changes and why. Add a test that fails without the fix.
- Preserve the separation between public output and private evidence.
- Review new scanner binaries, version pins, hashes and transitive dependencies.
- Extend the profile explicitly for new asset types. Include missing, malformed and unexpected inputs in tests.
- Keep the English and Korean quick starts consistent.
- Submit only material you have the right to contribute under the repository license.
