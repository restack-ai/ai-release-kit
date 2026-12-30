# AI Release Kit

[한국어 안내](README.ko.md) · [Team responsibilities](docs/operations.md) · [Inventory format](docs/profile.md) · [GitHub setup](docs/github.md)

A starter repository for teams shipping AI software. Build one CycloneDX 1.6 bill of materials for the release that users receive. Keep the application, packages, model weights and any shipped data identifiable even when they follow different release schedules.

The included example is a Python predictor with a local library and a two-parameter model. It runs offline. The live path adds Syft for package discovery and Grype for vulnerability checks. The CLI uses the Python standard library. No commercial account, cloud platform or organizational directory is required.

## What changed in 0.2.2

- [Share a private kit](docs/github.md#share-a-private-kit) with trusted private callers in the same GitHub.com organization. Pin the reviewed workflow and its kit files with one commit SHA.
- Kit tags scan the example. Product tags can build a candidate. Set `candidate_on_tag: false` for scan-only runs. The [caller template](templates/caller.yml) checks the artifact ID before a downstream job can use it.
- [Check the monitored count](docs/github.md#check-the-monitored-count) against the releases you support. The count appears after all enrolled SBOMs pass.

**Rescan mixed-language releases made before 0.2.1.** A local Syft setting could limit discovery to one ecosystem. Run `scan` against the original payload and reconcile the packages. Rescanning an old SBOM alone cannot recover missing entries. Run `python3 tools/check_scanner_coverage.py` with the pinned Syft to test Python and npm detection together.

See [GitHub setup](docs/github.md) to pin a reviewed product plan, encrypt private evidence, or require at least one supported release.

## Multi-repository releases

The [offline multi-repository example](examples/multi-repo/README.md) creates two component repositories and a tagged product repository. A product maintainer selects exact commits. The kit combines the reviewed files into one release and keeps a private map of the sources. The same bytes and declared components give the same public archive as the single-project example.

Use [the reusable GitHub workflow](docs/github.md) from other repositories. Pin a reviewed 40-character kit commit SHA in the caller. The workflow stages its own kit files from that commit. Tests run in the staged kit, while the product inventory and tag are checked in the caller checkout. The [multi-repository guide](docs/multi-repo.md) covers source selection, private evidence and trust limits.

The kit can stay private when trusted private repositories in the same organization call it. No personal access token or deploy key is needed. Read [the access and log implications](docs/github.md#share-a-private-kit) first. Component repositories fetched through `sources.json` must still be public.

## Try the example

From this directory, use Python 3.11 or newer. The commands below use a POSIX shell. On Windows, use WSL or supply the exact ZIP path in place of a shell wildcard.

```bash
python3 -B examples/linear/payload/runtime/predict.py 3.5
python3 -m releasekit check
python3 -m releasekit demo
python3 -m releasekit verify --demo out/demo/bundle/*.zip
python3 -m unittest discover -s tests -v
```

Expect `score=8.000`. The ZIP contains the same payload, `sbom.cdx.json` and `SHA256SUMS`. Inspect the standalone SBOM and external ZIP checksum in `out/demo/bundle/`. Use `-B` when running Python from a staged directory to prevent cache files from entering the payload. Each run preserves earlier output. To repeat a build, choose a fresh directory with `python3 -m releasekit --out out/second demo`.

**Demo output is unscanned.** The filename and the SBOM identify it as a demo. A candidate requires live scans, a clean Git checkout and an exact version tag. Publication remains a separate maintainer decision. The caller template's `handoff` job checks the candidate artifact ID and deploys nothing. See [how to connect a publisher](docs/github.md#hand-off-a-candidate).

### Rehearse with three repositories

Use Git 2.29+ and a fresh output directory. This creates local commits only and requires no token.

```bash
python3 tools/example_repos.py
python3 -m releasekit --sources out/example/product/sources.json --repos out/example/repos --out out/example/result demo
python3 -m releasekit --sources out/example/product/sources.json --repos out/example/repos --out out/example/result verify --demo out/example/result/demo/bundle/*.zip
```

Compare `out/example/result/demo/private/source-map.json` with the public files under `out/example/result/demo/bundle/`. Commit pins and review references remain in the source map. These synthetic repositories are for offline use only.

## How a change reaches users

```mermaid
flowchart TD
    A["Stage the exact files"] --> B["Compare versions and hashes"]
    B --> C["Scan software and review licenses"]
    B --> D["Review model and data provenance"]
    C --> E{"Release checks passed?"}
    D --> E
    E -->|No| F["Fix or document a scoped exception"]
    F --> A
    E -->|Yes| G["Verify the ZIP and CycloneDX inventory"]
    G --> H["Maintainer approves and publishes"]
    H --> I["Recheck supported versions"]
    I -->|Affected| A
```

The diagram includes human decisions. Automation checks file integrity, declared package licenses, scanner results and package contents. A maintainer evaluates model behavior, data rights, residual risk and disclosure scope. Record that decision using the [release review](templates/release-review.md).

## Adopt it

1. Keep `examples/linear` intact for tests. Copy it to `project/`, replace the example files, and set `KIT_PROJECT=project` in your shell and GitHub repository variables.
2. Start with one independently delivered application or library. Give a separately versioned model its own component. Map the files you actually distribute. See [the profile and limits](docs/profile.md).
3. Run `inventory` on each built software component. Review the proposed packages, update `release.json`, then run `lock` and review the file diff. Set your license list, vulnerability threshold and review process.
4. Run `scan` locally and on pull requests. Configure private reporting, protected tags and reviewers before opening the repository. Use the [GitHub checklist](docs/github.md).
5. Tag the reviewed commit. Verify the candidate, obtain approval, then publish through your chosen channel. Add each supported public SBOM to the [monitoring index](supported/README.md), then [check the monitored count](docs/github.md#check-the-monitored-count).

In this repository, `v*` tags mark kit versions until you set the GitHub variable `KIT_PROJECT` or `KIT_SOURCES`. Those tag runs check the kit and scan the bundled example, with no product candidate or upload. Setting either variable enables candidates and requires each `v*` tag to match the product version exactly. See [caller settings](docs/github.md#choose-a-caller) for the reusable workflow's `candidate_on_tag` input.

| Stage | Command after `python3 -m releasekit` | Result |
| --- | --- | --- |
| Inspect a new build | `inventory project/payload/runtime` | Proposed packages and raw Syft JSON |
| Prepare a component | `export-component runtime --dest out/app-input` | Reviewed descriptor and payload for a source repository |
| Stage public Git inputs | `--sources product/sources.json fetch-sources --dest out/repos` | Pinned objects for the selected product |
| Refresh file hashes | `lock` | Rewrites the selected manifest for review |
| Check declared inputs | `check` | Offline integrity and policy validation |
| Rehearse packaging | `demo` | Unscanned example or preview |
| Check current software | `scan` | Live component reports under `out/scan/private/` |
| Prepare a tagged release | `candidate` | Verified bundle plus separate local review evidence |
| Compare a candidate | `verify path/to/archive.zip` | Checks against trusted project files and regenerated SBOM |
| Follow supported releases | `monitor --require-enrolled` | Rechecks enrolled SBOMs with Grype and fails on an empty index |

## What is covered

This starter targets file-based releases. A Docker archive can represent one image. For a hosted platform, keep a deployment ledger that joins immutable images, serving configurations and model revisions. [The operating guide](docs/operations.md) explains that workflow. The kit does not query production, sign releases, evaluate model safety or enforce a human's identity. It cannot prove the absence of undiscovered dependencies or vulnerabilities.

Software inventory and model provenance serve different purposes. The example uses CycloneDX model components and custom properties, with a model card as supporting evidence. It does not claim a full training lineage or automatic compliance with any regulation.

[Validation and live trial](docs/validation.md) · [Changelog](CHANGELOG.md) · [Security reporting](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Apache License 2.0](LICENSE) · [External references](docs/references.md)
