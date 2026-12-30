# Release profile

Keep three inputs under the project directory selected by `--project` or `KIT_PROJECT`. The default is [examples/linear](../examples/linear). The CLI runs from the repository root.

| Input | Purpose | Who changes it |
| --- | --- | --- |
| [release.json](../examples/linear/release.json) | Reviewed product version, component graph, package inventory, file hashes and public facts | Component and release maintainers |
| [policy.json](../examples/linear/policy.json) | License allowlist, vulnerability threshold and scoped exceptions | Security reviewer |
| [payload/](../examples/linear/payload) | One directory per component ID containing the bytes to ship | Build or release engineer |

## Inventory rules

Use one stable product name and the exact release tag in `version`. Each component has an independent version, a supplier, one SPDX license ID, an owner, a list of component IDs in `depends_on`, a list of packages and a map of relative file paths to lowercase SHA-256 digests. Package entries give name, version, versioned package URL and one license ID. The example uses a local demonstration distribution. Its package URL describes Python package identity and does not establish that a public registry hosts it.

Only regular files are packaged. Paths use portable segments of up to 128 characters, starting with a letter or digit and continuing with letters, digits, dots, hyphens, underscores or plus signs. Hidden files, spaces, path collisions, reserved device names and symbolic links are rejected. This is a narrow file archive profile. Package a complex application as an image if file modes, links or a full virtual environment must survive distribution. The ZIP stores regular files with mode 0644.

| Component type | Evidence required | Automated processing |
| --- | --- | --- |
| `application` or `library` | Staged code, notices and nonempty reviewed inventory | Syft directory scan, exact package comparison, Grype scan |
| `container` | A single exported Docker tar, registry digest and reviewed packages | Syft Docker archive scan, exact package comparison, Grype scan |
| `machine-learning-model` | One weight file, a Markdown card, revision, training-source description and optional LICENSE or NOTICE | File hashes and metadata checks |
| `data` | Approved distributable data files and source documentation | File hashes and declared license checks |

Software scans must identify at least one package. For a dependency-free single script, provide genuine package metadata or implement and test a separately reviewed zero-package policy. Do not manufacture a dependency to get a passing result. A purely model-only release needs its own model review route. This CLI requires at least one software component for a live candidate.

**Model fields.** The example supports a single `json`, `safetensors`, `onnx` or `gguf` file. A filename check is a format hint. It does not parse or load model contents. Keep loading code in a scanned software component. Review external tensors, additional shards, adapters and tokenizers before extending the file profile. Treat data components as inert data only. Never reclassify code as data to skip a scan.

**Registry-pinned models.** `pin-model` sets `model.revision` to `pin-sha256:` followed by the SHA-256 of a private pin file. [Pin a model from MLflow or Hugging Face](registry.md) explains the steps. These rules then apply to the component.

- The weights can stay out of `payload/COMPONENT_ID/`. The kit then reads them from the store selected by `--pins` or `KIT_PINS`.
- The Markdown card must be in the payload directory. Only `LICENSE` and `NOTICE` can accompany the card and weights.
- `lock` can refresh the card and notice hashes. It stops if the weights differ from the pinned SHA-256.
- The card, license and `training_source` remain your reviewed statements. Update them when you select another model.

**Image fields.** Set `type` to `container`. Add an `image` object with `archive` set to the Docker archive filename and `registry_digest` set to the platform-specific `sha256:…` manifest digest. Also record the archive hash in `files`. Compare the export receipt to the registry reference independently. The kit hashes the tar and records both identifiers. It cannot establish that the two refer to the same build.

## Prepare the reviewed inventory

On Linux x86_64 the following commands install digest-pinned scanners into a new directory. Use a trusted installation on other platforms. The optional `KIT_SYFT` and `KIT_GRYPE` variables accept absolute executable paths.

```bash
mkdir -p out
bash tools/install-scanners.sh "$PWD/out/scanners"
export PATH="$PWD/out/scanners:$PATH"
cp -R examples/linear project
export KIT_PROJECT=project
python3 -m releasekit inventory project/payload/runtime
```

1. Compare `out/inventory/packages.json` with the build, license files and raw `inventory.syft.json`. Repeat with a fresh `--out` per component. For an image, use `inventory --archive project/payload/api/api.tar`.
2. Set the reviewed `packages` list in the matching component. Investigate missing or unexpected entries. This profile requires one distinct license value per detected package and a unique package URL in each component. Multiple licenses, absent licenses and ambiguous versions require review and potentially an adapter change.
3. Refresh hashes with `python3 -m releasekit lock`. This updates the manifest in place. Compare the diff to a trusted build and review model origins before merging.
4. Run `python3 -m releasekit check` and `python3 -m releasekit scan`. The live gate compares the observed packages exactly, including versions and licenses. Inspect each report in `out/scan/private/`. Resolve discrepancies at the source.
5. Review license text, notices, source offers and redistribution terms separately. Configure the allowlist with single valid SPDX identifiers. The CI schema check verifies the identifier set used in the SBOM. The offline check only compares identifiers with the local allowlist.

## Handle a vulnerability

The example threshold is High. Critical and unrecognized severities also block. Findings below the threshold remain in the private report for review. A scanner error, unreadable report, unexpected ignored finding, expired exception or failed comparison stops packaging. Grype is configured to update its database and enforce a maximum database build age of 120 hours. Tune these choices for your project.

The adapters run each scanner in a temporary directory with an empty configuration. They pass through system paths, home and cache locations, temporary directories, the locale, proxies, and TLS certificate paths. Grype may also use `GRYPE_DB_CACHE_DIR`. The kit sets its own database update and age checks. It rejects nonempty `SYFT_EXCLUDE` and `GRYPE_EXCLUDE` for the corresponding tool and drops other inherited scanner options.

Syft must report its default cataloger request for the target and name the active catalogers. A directory uses `directory` and `file`. A Docker archive uses `image` and `file`. The kit rejects additional selections and removals. Grype fix-state filters and ignored findings stop the gate. Missing severity data counts as unknown.

Run `python3 tools/check_scanner_coverage.py` to verify the installed Syft with a mixed Python and npm fixture. The check sets a Python-only selection in the parent process and expects all three package URLs. Review representative builds for every ecosystem you ship.

Prefer remediation. If risk is explicitly accepted, add an entry like the following to `exceptions`. This example is **intentionally expired and nonfunctional**. Replace the example values using a reviewed decision and the `files_sha256` printed by `check`. Remove obsolete exceptions before refreshing a changed build. The expiry date is exclusive at midnight UTC.

```json
{
  "component": "runtime",
  "version": "1.2.0",
  "files_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "purl": "pkg:pypi/kit-linear@0.4.0",
  "advisory": "TEST-001",
  "expires": "2000-01-01",
  "reviewer": "security-reviewer",
  "reason": "Public-safe summary of a verified mitigating control",
  "record": "EXAMPLE-001"
}
```

The scope covers one component version, file-set digest, package URL and advisory. License denials, scan failures and file mismatches cannot be waived through this list. The expiry and scope are machine-checked. Identity and approval authority require a protected review process. A public policy file is visible to everyone. Keep embargoed vulnerabilities and sensitive rationales in a private process.

## Read the output

The public SBOM represents product-to-component and component-to-package relationships. Nested file entries carry hashes. The graph is an inventory of reviewed dependencies at component granularity. It does not infer the exact package-to-package dependency graph. Preserve native scanner outputs for richer analysis. Component owners and exception details are excluded from the generated SBOM, but supplier names, file paths, package URLs, model provenance fields and all payload files are public.

The `verify` command rebuilds the expected SBOM and checksums using the trusted project and kit version. It checks ZIP member names, counts, sizes and content without extracting them. For an older release, use its original trusted checkout. Verify the separately published archive digest or signature through a trusted channel. A replacement archive and matching replacement checksum alone provide no publisher authentication.
