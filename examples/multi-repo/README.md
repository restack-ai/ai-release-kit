# Rehearse a release from three local Git repositories

Run this exercise from the kit root with Python 3.11+ and Git 2.29+. No remote
access, tokens, scanner installation or application build is required.

```bash
python3 tools/example_repos.py --dest out/example
python3 -m releasekit --sources out/example/product/sources.json --repos out/example/repos --out out/example/result demo
python3 -m releasekit --sources out/example/product/sources.json --repos out/example/repos --out out/example/result verify --demo out/example/result/demo/bundle/scalar-predictor-v1.0.0-demo.zip
```

The first command splits the [linear predictor](../linear/release.json) into
three Git repositories. Each repository has a fixed initial commit for the
same input bytes. To repeat the exercise, pass a fresh destination to the
first command and use the two commands it prints.

| Local repository | Owner's decision | Files to inspect |
| --- | --- | --- |
| `out/example/repos/runtime` | Ship application 1.2.0 with library 0.4.0 and a dependency on the model | `component.json` and `files/` |
| `out/example/repos/model` | Ship model 0.2.0, its card and license | `component.json` and `files/` |
| `out/example/product` | Select both component commits for product tag `v1.0.0` | `sources.json` and `policy.json` |

Compare the commit IDs in `sources.json` with the two source revisions
printed by the script. In `out/example/result/demo/bundle/sbom.cdx.json`,
find the runtime's dependency on the model and the weight file's SHA-256.
The ZIP includes the payload, public inventory and checksums.

**Scope.** The example uses synthetic review IDs and origin URLs. Never push
to the example origins or use them with the public source fetch command.
Only the local product repository receives a tag. The demo does not scan for
vulnerabilities or authorize publication. See [multi-repository releases](../../docs/multi-repo.md)
for real source selection and review.
