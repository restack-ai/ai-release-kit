# Pin a model from Hugging Face or MLflow

Use this guide when a release ships one weight file from a model registry. `pin-model` downloads the file, stores it under its SHA-256 and proposes the change in `release.json`. You review that change like any other. `fetch-models` restores the same bytes later.

A pin fixes the bytes. It does not show that a model is safe, licensed or approved for release.

## Try it with a local MLflow server

This example registers the kit's own two-parameter model and pins it. You need Python 3.11 or later for the kit and an environment with `mlflow` installed for the server. We tested MLflow 3.19.0. Run everything from the kit root with a fresh `out/registry-demo`.

**1. Copy the example and move the old weights aside.** Keep the card and license in place. The payload may hold only component directories, so put the old file outside it.

```bash
mkdir -p out/registry-demo/old
cp -R examples/linear out/registry-demo/project
mv out/registry-demo/project/payload/model/weights.json out/registry-demo/old/
```

**2. Start MLflow in a second terminal.** Run this from the kit root too.

```bash
mlflow server --host 127.0.0.1 --port 5000 \
  --backend-store-uri sqlite:///out/registry-demo/mlflow.db \
  --artifacts-destination out/registry-demo/artifacts
```

**3. Register the weights.** Use the Python environment that has `mlflow`.

```bash
python3 - <<'PY'
from mlflow import MlflowClient
client = MlflowClient("http://127.0.0.1:5000", "http://127.0.0.1:5000")
run = client.create_run(client.create_experiment("registry-demo")).info.run_id
client.log_artifact(run, "out/registry-demo/old/weights.json", "model")
client.create_registered_model("scalar-demo")
model = client.create_model_version("scalar-demo", f"runs:/{run}/model", run,
                                    tags={"license": "apache-2.0"})
client.set_registered_model_alias("scalar-demo", "champion", model.version)
PY
```

**4. Pin version 1.** Use a private terminal to inspect the pin. `EXPECTED` is the digest that `examples/linear/release.json` already records for these weights, so it does not come from MLflow. For a real model, get it from the training job or publisher through a separate channel.

```bash
unset KIT_SOURCES KIT_REPOS
export MLFLOW_TRACKING_URI=http://127.0.0.1:5000
export KIT_PROJECT=out/registry-demo/project
export KIT_PINS=out/registry-demo/store
EXPECTED=de2508ac132045050dc6da7aba7dbb6adee22e1a45112ec1471688402aabb2ce
python3 -m releasekit pin-model model models:/scalar-demo/1 \
  --file weights.json --sha256 "$EXPECTED"
python3 -m json.tool "$KIT_PINS"/pins/*.json
```

The command prints the new `model.revision`, the size, the SHA-256 and `PENDING REVIEW`. The private pin shows `"ref": "models:/scalar-demo/1"` and `"digest_basis": "reviewer"`. `--file` is relative to the registered model's directory.

**5. Pin through an alias.** The kit looks up the alias once and records the version number. Moving `champion` later does not change this pin.

```bash
python3 -m releasekit pin-model model models:/scalar-demo@champion \
  --file weights.json --sha256 "$EXPECTED"
```

Each run writes a new pin with a new random value, so `model.revision` changes even though the weights are the same. `release.json` now names the second pin.

**6. Review, then build offline.** You can stop the MLflow server first. `diff` exits with status 1 because the files differ.

```bash
diff examples/linear/release.json "$KIT_PROJECT/release.json"
python3 -m releasekit check
python3 -m releasekit --out out/registry-demo/result demo
python3 -m releasekit --out out/registry-demo/result verify --demo out/registry-demo/result/demo/bundle/*.zip
```

Only `model.revision` differs. The ZIP contains `weights.json`, read from the store. The demo is unscanned, as in the [README example](../README.md#try-the-example).

## Pin from Hugging Face

First [prepare the card, license and version](#change-the-model-or-its-version) for the model you are pinning. `REVISION` can be a commit, or a branch or tag whose name has no slash. Set `EXPECTED` to the new model's independent digest. The kit asks the Hub for the full commit SHA and downloads from that commit.

```bash
python3 -m releasekit pin-model model hf://OWNER/MODEL@REVISION \
  --file model.safetensors --sha256 "$EXPECTED"
```

Read `ref` in the new pin. It has the form `hf://OWNER/MODEL@` followed by 40 hex characters. Compare that commit with the one you reviewed. A branch may have moved since then.

## Know who vouches for the digest

`digest_basis` in the pin records where trust in the bytes started.

| Value | When | What it means |
| --- | --- | --- |
| `reviewer` | You passed `--sha256` | The bytes match your value. The kit cannot tell where you got it, so record the source in your review. |
| `registry` | Hugging Face, no `--sha256` | The bytes match the SHA-256 that the Hub lists for a large file, or the Git blob ID (SHA-1) of a regular file. Both values come from the same place as the file. |
| `first-download` | MLflow, no `--sha256` | Nothing vouches for the bytes. The kit warns and trusts this download. Confirm the SHA-256 before you commit. |

An MLflow pin includes a SHA-256 of the tracking server address. A restore checks that value before contacting the server, including before sending credentials. Use the same scheme, host and port as the original pin. A complete store needs no server settings.

An MLflow version can serve different bytes after its artifacts are overwritten. Later fetches must match the pinned SHA-256 in every case.

## Settings and stored files

| Setting | Use |
| --- | --- |
| `--pins DIR` or `KIT_PINS` | Private store. Put the option before the command name. Use a private directory on a filesystem with hard link support. Keep it outside the payload, component clones and any public repository. |
| `MLFLOW_TRACKING_URI` | `https://HOST[:PORT]` or `http://127.0.0.1:PORT`, without a path or credentials. Confirm the address before the first authenticated request. |
| `--auth` | Requires HTTPS. Sends `HF_TOKEN` to Hugging Face or `MLFLOW_TRACKING_TOKEN` to MLflow as a bearer token. Put it after the command name. Without it, the kit ignores both variables. |

| File in the store | Contents |
| --- | --- |
| `pins/PIN_SHA256.json` | Registry reference, file path, size, digests and license claim. The name matches the value after `pin-sha256:` in `model.revision`. |
| `blobs/WEIGHTS_SHA256` | The weight file. The name matches its entry in `files`. |

Commit `release.json`, the card and the notices. With Git available, the kit warns if Git could include pins or weights in a commit. Inspect the staged files yourself. Keep the store private because a pin can reveal internal model names and paths. The ZIP contains the weight file. Its SBOM records the pin digest and weight SHA-256. The kit omits registry locations from these generated fields. Check the rest of the public metadata and card for details you do not want to disclose. `candidate` also saves the pin as `private/COMPONENT.pin.json`.

## Change the model or its version

`pin-model` leaves your card, `LICENSE`, `NOTICE` and version numbers unchanged. It stops if a companion file differs from its reviewed hash. **The example's card and Apache-2.0 license describe the scalar example only.** They give you no right to redistribute another model.

1. While the current weights are still in the payload or store, replace the card, `LICENSE` and `NOTICE` with the texts that apply to the new model. In `release.json`, update the component's `version`, `supplier`, `license` and `training_source`, and the product `version`.
2. Run `python3 -m releasekit lock` and review the new hashes.
3. Move any weight file out of `payload/COMPONENT/`. The kit never replaces local weights.
4. Run `pin-model` with the new reference and an independent `--sha256`.
5. Review the `release.json` diff and the pin together. Run `check`, then commit.

The component license must be in the `policy.json` allowlist. If the registry states a license, it must equal the component's license, ignoring case. MLflow has no license field, so the kit reads a `license` tag on the model version. A missing, `other` or `unknown` claim gives a warning, and you must confirm the terms with the publisher. A matching claim is still only the uploader's statement. Do not infer license terms from shortened labels. For example, `gpl-3.0` does not match `GPL-3.0-only` or `GPL-3.0-or-later`. Confirm an exact identifier with the publisher before proceeding.

Keep the old pin and weights while you need to verify or sign older releases. When restoring from the registry, the recorded license claim must still match, ignoring case. If the claim disappears or changes, review the new metadata first.

## Hand over and restore the store

Send each reviewed `pins/PIN_SHA256.json` through an access-controlled channel. Include the corresponding `blobs/WEIGHTS_SHA256` if the recipient has no registry access. The recipient checks out the reviewed project, sets `KIT_PROJECT` and `KIT_PINS`, restores any missing weights and runs `check`. Never send registry tokens with the store.

With only the pins, restore the weights from the registry. For a [multi-repository product](multi-repo.md), fetch the component clones first and keep the store outside them. `export-component` leaves pinned weights out of the export.

```bash
python3 -m releasekit --project project --pins STORE fetch-models
python3 -m releasekit --sources product/sources.json --repos out/repos --pins STORE fetch-models
```

`fetch-models` checks every pin before its first request and skips weights that are already stored and intact. Run `check` afterward. The release uses the payload copy first if present and rejects a changed copy even when the stored blob is intact. Only `pin-model` and `fetch-models` contact a model registry. `check`, `lock`, `demo`, `verify` and `export-component` work offline. `scan` and `candidate` read the store, but Grype may update its database over the network.

In CI, [disable Git line-ending conversion for the store](github.md#supply-registry-pinned-models) before committing it. The reusable workflows read a store from the `model_pins` directory in the caller checkout. They never contact the registry, so include the `blobs/` files there unless the payload already has the weights.

## Recover a missing or damaged store

| Problem | Action |
| --- | --- |
| `missing or linked model blob` or `missing or linked directory` for `blobs` | Run `fetch-models`, or copy the file from a trusted store. |
| `pinned weights changed`, `stored weights changed` or `stored weights have another size` | If the payload has its own weight file, move that file out. Otherwise move the blob named by the weights' SHA-256 out of `blobs/`. Keep it for investigation, then run `fetch-models`. |
| `missing or linked registry pin` or `registry pin differs from model.revision` | Restore the pin from a trusted store or the candidate's private evidence. The registry cannot recreate it. Without a copy, pin and review again. |
| The registry file, version or license changed | `fetch-models` stops. Restore the weights from a trusted store, or review the change as a new pin. |

## Limits

- **One complete file.** Each model component has one `json`, `safetensors`, `onnx` or `gguf` file. The kit rejects common index and numbered shard names. Confirm that the file is complete and usable on its own. Configuration and tokenizer files need a [separate component](profile.md#inventory-rules).
- **Paths.** Use a relative path in the [portable format](profile.md#inventory-rules). The weights keep the local name from `release.json`. Only the extension can change, so check that your application loads the new name.
- **MLflow access.** The version must be `READY` and the server must proxy its artifacts. Run artifacts, logged models and `mlflow-artifacts:/` paths must resolve to that same server. Direct storage URLs, URL path prefixes and basic authentication are unsupported.
- **Hub access.** Use the current repository name. The kit rejects renamed repositories. Private and gated models need `--auth` and approved access.
- **Redirects.** MLflow redirects are rejected. Hugging Face downloads may redirect to a fixed list of its hosts. The token goes only to `huggingface.co`.
- **Transfers.** Metadata is limited to 8 MiB, which can exclude Hub repositories with very many files. A download can take up to four hours, with a 30-second idle limit. There is no retry, resume or proxy support. The kit needs a file size. If the first MLflow response omits `Content-Length`, the kit looks up the exact file in the artifact listing. Later downloads use the pinned size.

See the [release profile](profile.md) for file rules, [team responsibilities](operations.md) for model review and [private provenance](provenance.md) for signing.
