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

Python 3.11+ and Git run the core offline tests. They use temporary repositories
and synthetic scanner reports. The gate, handoff and evidence tests require Bash. The encryption
round trip also requires GnuPG, gpgconf and tar. Check the test output for skips.
Run `python3 tools/check_scanner_coverage.py` with the pinned Syft and
`python3 -m releasekit scan` before merging scanner or inventory changes.
Choose a fresh output directory on subsequent runs. See [GitHub setup](docs/github.md) for schema checks.

The default suite skips real Cosign operations. For changes to signing, run the
full suite with a reviewed Cosign v3.1.7 and check that no tests were skipped.
On Linux x86_64 the following installer needs network access and a new directory.
The tests use disposable keys and run offline.

```bash
mkdir -p out
bash tools/install-cosign.sh "$PWD/out/cosign"
PATH="$PWD/out/cosign:$PATH" KIT_TEST_COSIGN=1 python3 -m unittest discover -s tests -v
```

Repeat the [signing checks](docs/validation.md#signing-checks) with real candidates.

The model registry tests start temporary servers on the loopback interface and
use synthetic data. They need no registry account or SDK. Keep tokens, real
weights, private pin files and signed download URLs out of the fixtures.
For changes to registry behavior, repeat the [registry checks](docs/validation.md#registry-checks).

For changes to tag handling or uploads, run the focused tests on Linux.

```bash
python3 -m unittest discover -s tests -p test_gate.py -v
python3 -m unittest discover -s tests -p test_handoff.py -v
```

The suite runs the shipped gate and ID checks and guards the workflow inputs.
Repeat the [hosted tag cases](docs/validation.md#tag-behavior-regression)
when changing GitHub expressions, sharing or artifact handling.

For changes to monitoring, run the [dashboard example](docs/vex.md#try-it-offline)
and [review checks](docs/validation.md#vulnerability-review-checks). Include a
blocked scan and a partial scan. Preserve the original evidence and use a new
output directory for each replay.

## Review expectations

- Explain which release decision changes and why. Add a test that fails without the fix.
- Preserve the separation between public output and private evidence.
- Review new scanner binaries, version pins, hashes and transitive dependencies.
- Extend the profile explicitly for new asset types. Include missing, malformed and unexpected inputs in tests.
- Keep the English and Korean quick starts consistent.
- Submit only material you have the right to contribute under the repository license.
