# One product from multiple repositories

A release maintainer selects exact commits of independently versioned components. The kit reads their Git objects, compares the shipped files with each component inventory, applies one product policy and generates one CycloneDX document. Each software component is scanned again for a live candidate. An upstream review ID is useful evidence, but never substitutes for that scan.

[Run the offline rehearsal](../examples/multi-repo/README.md) · [Configure the caller](github.md) · [Review policy](profile.md)

```mermaid
flowchart TD
    A["App repository · component.json + files"] --> P["Product repository · sources.json + policy.json"]
    B["Model repository · component.json + files"] --> P
    P --> S["Read selected Git objects and compare inventory"]
    S --> C["Recheck the software with Syft and Grype"]
    S --> M["Check model metadata and bytes"]
    C --> G{"Product policy passes?"}
    M --> G
    G -->|Yes| D["Verified candidate ZIP and public SBOM"]
    G -->|No| R["Stop and return findings to maintainers"]
    D --> E["Human review and distribution"]
```

## 1. Component maintainers prepare reviewable files

Each source directory holds a single `component.json` descriptor and a sibling `files/` tree containing only the bytes intended for delivery. The descriptor is a single component object from the [release profile](profile.md). Its `files` map uses paths relative to `files/`. The component ID must match its product entry. Keep all dependencies on other product components in `depends_on`.

For an existing project, export one reviewed component at a time into a **fresh** directory. For example, from the kit root run the following.

```bash
python3 -m releasekit --project examples/linear export-component runtime --dest out/app-input
python3 -m releasekit --project examples/linear export-component model --dest out/model-input
```

Inspect the files and descriptor together. Commit them to the corresponding component repository, for example under `distribution/runtime/`. Retain a reviewed decision for that commit. Only the selected descriptor and its `files/` tree are read. The rest of the source repository stays outside the release.

For a component maintained independently, start with its exported descriptor. Use `inventory` on new software builds, reconcile packages and notices, update file hashes and record the new version. Changing a pinned source always requires a new reviewed product selection. The product-level `lock` command cannot rewrite component evidence in multi-repository mode.

## 2. Product maintainers select the inputs

Commit a product plan and a sibling [policy.json](../examples/linear/policy.json) to the product repository. The plan can be at the root or under a directory such as `product/`. The offline rehearsal produces the following example. The repository names, review references and commits belong to the local fixtures. **Do not fetch these example names from GitHub.**

```json
{
  "name": "scalar-predictor",
  "version": "v1.0.0",
  "license": "Apache-2.0",
  "supplier": "Example Maintainers",
  "sources": [
    {
      "id": "runtime",
      "repository": "example/runtime",
      "commit": "ff4148f2e67cb3eefd1a31a57ea76cbccc7bc28b",
      "path": ".",
      "version": "1.2.0",
      "review": "DEMO-REVIEW-01"
    },
    {
      "id": "model",
      "repository": "example/model",
      "commit": "25175fc9fcdadea5220181c1fbd8720faa326323",
      "path": ".",
      "version": "0.2.0",
      "review": "DEMO-REVIEW-02"
    }
  ]
}
```

| Field | Review rule |
| --- | --- |
| Product version | Must match the exact product tag for a candidate. The default workflow selects tags starting with `v`. |
| Component ID and version | Must match the component descriptor exactly. IDs must be unique, including case-insensitive comparisons. |
| Repository | A GitHub `owner/repo` slug. The CLI checks the local HTTPS origin label. |
| Commit | A full lowercase 40-character SHA-1 commit ID. Branches, abbreviated IDs and annotated tag objects are rejected. |
| Path | A source directory relative to the commit root. Use `.` for the root. Multiple components may use different paths in the same repository. |
| Review | A public-safe reference to the decision for that component. The CLI requires a nonempty value. The maintainer checks its authenticity and scope. |

An application can depend on a model in another repository. Every referenced component must be selected. If multiple repositories contribute to a single binary, build it first in a trusted build job. Export that final binary as one component and retain all build input commits in a provenance record. This version does not build arbitrary source trees or merge supplier SBOMs. A model component can [use weights from a registry](#use-registry-pinned-models).

## 3. Assemble by commit

For **real public repositories** with the reviewed plan already in your checkout, run the following from the product repository. Install the kit on the Python path from its reviewed checkout if it resides elsewhere. A local example is `export PYTHONPATH=/absolute/path/to/ai-release-kit`. Use Python 3.11 or later, Git 2.29 or later and fresh output directories.

```bash
export PYTHONPATH=/absolute/path/to/ai-release-kit
export KIT_SOURCES=product/sources.json
export KIT_REPOS="$PWD/out/source-clones"
python3 -P -m releasekit fetch-sources --dest "$KIT_REPOS"
python3 -P -m releasekit check
python3 -P -m releasekit demo
python3 -P -m releasekit verify --demo out/demo/bundle/*.zip
```

Use `--sources` and `--repos` before the subcommand to override these variables. A sources file selects its sibling policy and takes precedence over `--project`. To return to single-project mode, unset `KIT_SOURCES` and `KIT_REPOS`. If the kit is in the current directory and you use Python's safe-path flag, first set `PYTHONPATH` to its absolute trusted path.

The fetch helper requests the exact commit over HTTPS from GitHub. It performs no checkout and does not recurse into submodules. A fetch failure leaves no completed destination. For an offline or separately provisioned environment, supply a directory with one ordinary clone per component ID. The expected origin is `https://github.com/OWNER/REPO` with an optional `.git` suffix. The pinned Git objects must be present locally. Dirty source working trees and newer branches are ignored.

The product repository still needs a clean, tagged checkout for a candidate. Keep clones and generated output under an ignored directory or outside that checkout. With the [scanners installed](profile.md), run the live checks.

```bash
python3 -P -m releasekit scan
python3 -P -m releasekit candidate
python3 -P -m releasekit verify out/candidate/bundle/*.zip
```

### Use registry-pinned models

Pin each model in its own single project, because `pin-model` rejects `--sources`. The [registry guide](registry.md) covers that step.

1. The model maintainer reviews the pin and runs `export-component` with `--pins STORE` before the command name. The export leaves out the weights. Its descriptor keeps their SHA-256 and the pin ID.
2. The model maintainer commits the descriptor, card and notices to the component repository, then sends the pin file to the product maintainer through a private channel.
3. The product maintainer puts the pin files for all components in one store, under `pins/`. Keep the original file names. Keep the store outside the component clones. Use an ignored directory or a location outside the product checkout, unless you [commit it for GitHub Actions](github.md#supply-registry-pinned-models).
4. With `KIT_SOURCES` and `KIT_REPOS` set as above, the product maintainer restores the weights and checks the release.

```bash
export KIT_PINS=/absolute/path/to/model-store
python3 -P -m releasekit fetch-models
python3 -P -m releasekit check
```

`fetch-models` reads the descriptors at the commits in the plan and checks every pin before its first request. It also checks `KIT_APPROVED_SOURCES_SHA256` when set. It contacts a registry only for weights missing from `blobs/`. For an offline machine, copy the complete store there and skip `fetch-models`.

Component repositories fetched by `fetch-sources` are public, so the card, weight SHA-256 and pin ID are public too. The pin file and weights stay in the store until you commit or release them.

### Pin a reviewed plan

After reviewing the exact `sources.json` bytes and the linked decisions, record the lowercase SHA-256 in a separate, access-controlled location. Use `sha256sum product/sources.json` on the reviewer's trusted checkout. Supply the saved value as `KIT_APPROVED_SOURCES_SHA256` in the local candidate environment or as a GitHub Actions variable in the caller repository. Do not calculate this value from the candidate checkout during the job.

When a pin is set, `candidate` rejects a different plan, including a changed review reference. It also rejects a fallback to single-project mode. The check runs before the software scans. Remove the pin when deliberately switching to a single project. An unset pin produces a warning for a multi-repository candidate. The private receipt records `sources_pin_verified` as `true` only on a match. The digest covers the plan. The policy has its own hash, and approval authority still requires independent verification.

For [private provenance](provenance.md#sign-a-real-release), give the same independently approved digest to `attest` and `verify-attestation` as `KIT_APPROVED_SOURCES_SHA256`. Both check the pin when supplied. A matching pin at signing time says nothing about whether the build used it. If your process requires a pinned build, check `sources_pin_verified` on the private receipt before signing.

## 4. Verify and preserve the evidence

| Location beneath the output directory | Audience | Contents |
| --- | --- | --- |
| `candidate/bundle/` | Users after approval | Release ZIP, ZIP checksum and standalone public SBOM |
| `candidate/private/source-map.json` | Release team | Source commits, paths, review references, descriptor hashes and file-set digests |
| `candidate/private/receipt.json` | Release team | Product commit, version, plan hash, source map hash, scan review digest and ZIP hash |
| `candidate/private/COMPONENT_ID.pin.json` | Release team | Exact copy of the private pin file for each registry-pinned model |
| `candidate/private/` | Component and security reviewers | Native scanner output, normalized package lists and policy decisions |

After assembly and the candidate's tag and plan checks, the kit saves the source map before starting the scanners. A blocked scan can leave a map and partial reports. A map alone proves neither a successful scan nor approval. A changed map stops packaging. The demo also writes `demo/private/source-map.json` for inspection and has no scan receipt.

The candidate receipt records a pending human decision. Configure [encrypted evidence export](github.md#evidence-and-approval) before relying on CI to retain these records. A public product repository makes the plan itself public, even though the ZIP and SBOM omit the source map.

## Trust and scale limits

An origin URL can be edited locally. A commit pin protects selection of the reviewed content but does not establish publisher identity or prove that a review took place. Verify source ownership, signatures and reviewer authority separately. Protect the product plan, workflow, kit revision, support index and policy through repository rules.

Git symlinks, submodules within the payload and Git LFS pointer files are rejected. The example handles modest Git-tracked deliverables. Each fetch can download the complete tree at its selected commit. Use a [registry pin](#use-registry-pinned-models) to keep a single large weight file out of Git. Keep protected datasets and OCI artifacts in approved stores. Extend the staging adapter to verify their immutable digests and access controls before use. Do not add production credentials to public pull-request jobs.
