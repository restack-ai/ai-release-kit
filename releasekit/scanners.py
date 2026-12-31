"""Explicit live scanner adapters. The offline demo never calls these functions."""
import os
import re
import shutil
import subprocess
import tempfile
from contextlib import contextmanager, nullcontext
from pathlib import Path

from .core import (DIGEST, SEVERITIES, SOFTWARE, GateError, digest, encode, identity,
                   label, package_key, read, require, start_evidence)
from .pins import pin_id, read_pin, weight_path

BLOCKED = "blocking findings"
SAFE_FAILURES = {"support digest mismatch", "expected a candidate SBOM", BLOCKED}


@contextmanager
def private_stderr(path):
    with tempfile.TemporaryFile() as diagnostic:
        try:
            yield diagnostic
        except subprocess.CalledProcessError as err:
            if not diagnostic.tell():
                raise
            raise GateError(f"Grype exited with status {err.returncode}, "
                            f"see {path.name} in the private evidence") from None
        finally:
            if diagnostic.tell():
                diagnostic.seek(0)
                with path.open("xb") as log:
                    shutil.copyfileobj(diagnostic, log)


def run_json(tool, args, dest, *, private=False):
    prefix = tool.upper()
    binary = os.environ.get("KIT_" + prefix, tool)
    require(not os.environ.get(prefix + "_EXCLUDE"), f"remove {prefix}_EXCLUDE before scanning")
    env = {k: v for k, v in os.environ.items() if k in {
        "PATH", "SYSTEMROOT", "WINDIR", "TMP", "TEMP", "TMPDIR", "LANG", "HOME",
        "USERPROFILE", "LOCALAPPDATA", "XDG_CACHE_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR",
        "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"}}
    env[prefix + "_CHECK_FOR_APP_UPDATE"] = "false"
    if tool == "grype":
        if "GRYPE_DB_CACHE_DIR" in os.environ:
            env["GRYPE_DB_CACHE_DIR"] = os.environ["GRYPE_DB_CACHE_DIR"]
        env.update(GRYPE_DB_VALIDATE_AGE="true", GRYPE_DB_MAX_ALLOWED_BUILT_AGE="120h",
                   GRYPE_DB_AUTO_UPDATE="true", GRYPE_ONLY_FIXED="false")
    with tempfile.TemporaryDirectory() as cwd, dest.open("xb") as out:
        config = Path(cwd) / "defaults.yaml"
        config.write_text("{}\n", encoding="utf-8")
        env[prefix + "_CONFIG"] = str(config.resolve())
        with private_stderr(dest.with_suffix(".stderr")) if private else nullcontext() as stderr:
            subprocess.run([binary, *args], cwd=cwd, stdout=out, stderr=stderr, check=True, timeout=1200, env=env)
    report = read(dest)
    validate_report(tool, args, report)
    return report


def validate_report(tool, args, report):
    require(report["descriptor"]["name"] == tool, f"unexpected {tool} report")
    label(report["descriptor"]["version"], f"{tool} version")
    settings = report["descriptor"].get("configuration", {})
    require(isinstance(settings, dict), f"malformed {tool} configuration")
    require(not settings.get("exclude"), f"review {tool} path exclusions before proceeding")
    if tool == "syft":
        source = args[0].partition(":")[0] if args else ""
        scope = {"dir": "directory", "docker-archive": "image"}.get(source)
        catalogers = settings.get("catalogers")
        require(scope and isinstance(catalogers, dict) and
                catalogers.get("requested") == {"default": [scope, "file"]},
                "expected default Syft catalogers for this target")
        used = catalogers.get("used")
        require(isinstance(used, list) and used, "expected a nonempty list of active Syft catalogers")
        for name in used:
            label(name, "Syft cataloger")
    elif tool == "grype":
        # These options can remove coverage before the match list is emitted.
        filters = ("only-fixed", "only-notfixed", "ignore-wontfix", "ignore-states")
        require(not any(settings.get(key) for key in filters), "review Grype fix-state filters")


def inventory(report):
    packages = []
    require(isinstance(report["artifacts"], list) and report["artifacts"],
            "Syft returned no packages")
    for artifact in report["artifacts"]:
        entries = artifact.get("licenses")
        require(isinstance(entries, list) and all(isinstance(x, dict) for x in entries),
                f"malformed licenses for {artifact['name']}")
        licenses = {item.get("spdxExpression") or item["value"] for item in entries}
        require(len(licenses) == 1 and all(licenses),
                f"license needs review for {artifact['name']}")
        packages.append({"name": artifact["name"], "version": artifact["version"],
                         "license": licenses.pop(), "purl": artifact["purl"]})
    return sorted(packages, key=package_key)


def discover(path, dest, archive=False):
    """Inspect a new build before a reviewed manifest exists."""
    require(not path.is_symlink(), "linked scan target")
    if archive:
        require(path.is_file() and path.suffix == ".tar", "Docker tar required")
    else:
        require(path.is_dir(), "software directory required")
    dest.mkdir(parents=True, exist_ok=False)
    target = ("docker-archive:" if archive else "dir:") + str(path.resolve())
    report = run_json("syft", [target, "-o", "syft-json"], dest / "inventory.syft.json")
    (dest / "packages.json").write_bytes(encode(inventory(report)))


def findings(report, threshold, exceptions=()):
    require(isinstance(report["matches"], list), "malformed Grype matches")
    require(not report.get("ignoredMatches"), "review ignored findings before proceeding")
    result = []
    for match in report["matches"]:
        vuln = match["vulnerability"]
        # Grype omits the field when it has an advisory ID but no metadata.
        severity = vuln.get("severity") or "Unknown"
        label(severity, "severity")
        advisory, purl = vuln["id"], match["artifact"]["purl"]
        label(advisory, "advisory ID")
        require(isinstance(purl, str), "invalid finding purl")
        blocked = severity not in SEVERITIES or SEVERITIES.index(severity) >= SEVERITIES.index(threshold)
        ex = next((e for e in exceptions if e["advisory"] == advisory and e["purl"] == purl), None)
        result.append({"id": advisory, "purl": purl, "severity": severity,
                       "decision": "excepted" if blocked and ex else "block" if blocked else "review",
                       "exception": ex["record"] if blocked and ex else None})
    return result


def check_sbom_name(name):
    require(isinstance(name, str) and name.isprintable() and
            re.fullmatch(r"[^\s/\\:][^/\\:]*\.cdx\.json", name), "invalid SBOM filename")


def scan_sbom(sbom, dest, **options):
    return run_json("grype", ["sbom:" + str(sbom.resolve()), "-o", "json"], dest, **options)


def review_identity(component):
    return {"id": component["id"], "version": component["version"], "owner": component["owner"],
            "files_sha256": identity(component)}


def check_pin(path, component, project, pins):
    pin, data = read_pin(path, component)
    weights = weight_path(project / "payload" / component["id"], component, pins)
    require(weights.stat().st_size == pin["size"], f"{component['id']}: registry pin has another size")
    return data


def check_review_evidence(project, manifest, evidence, pins):
    rows = read(evidence / "reviews.json")
    require(isinstance(rows, list) and len(rows) == len(manifest["components"]),
            "incomplete component reviews")
    for component, row in zip(manifest["components"], rows):
        key = component["id"]
        require(all(row[k] == v for k, v in review_identity(component).items()),
                f"{key}: review describes a different component")
        if pin_id(component):
            check_pin(evidence / f"{key}.pin.json", component, project, pins)
        if component["type"] not in SOFTWARE:
            continue
        for tool in ("syft", "grype"):
            report = evidence / f"{key}.{tool}.json"
            require(report.is_file() and not report.is_symlink() and
                    digest(report) == row[tool + "_sha256"], f"missing or changed {report.name}")
        observed = evidence / f"{key}.observed.json"
        require(observed.is_file() and not observed.is_symlink() and
                observed.read_bytes() == encode(sorted(component["packages"], key=package_key)),
                f"missing or changed {observed.name}")
        require(all(f["decision"] in ("review", "excepted") for f in row["findings"]),
                f"{key}: unresolved blocking findings")


def review(project, manifest, policy, evidence, *, source_map=None, pin_files=None):
    start_evidence(evidence, source_map, pin_files)
    rows = []
    for c in manifest["components"]:
        key = c["id"]
        item = review_identity(c)
        rows.append(item)
        if c["type"] not in SOFTWARE:
            item["scope"] = "file integrity and metadata only; requires human review"
            continue
        folder = (project / "payload" / key).resolve()
        target = ("docker-archive:" + str(folder / c["image"]["archive"])
                  if c["type"] == "container" else "dir:" + str(folder))
        syft_path = evidence / (key + ".syft.json")
        grype_path = evidence / (key + ".grype.json")
        raw = run_json("syft", [target, "-o", "syft-json"], syft_path)
        observed = inventory(raw)
        (evidence / (key + ".observed.json")).write_bytes(encode(observed))
        require(observed == sorted(c["packages"], key=package_key),
                f"{key}: package drift, compare {key}.observed.json with release.json")
        report = scan_sbom(syft_path, grype_path)
        exceptions = [e for e in policy["exceptions"] if e["component"] == key]
        item.update({"scope": "package inventory, license and vulnerability checks",
                     "syft": raw["descriptor"]["version"], "syft_sha256": digest(syft_path),
                     "grype": report["descriptor"]["version"], "grype_sha256": digest(grype_path),
                     "findings": findings(report, policy["block_at"], exceptions)})
    require(any("syft" in row for row in rows), "live gate requires a software component")
    (evidence / "reviews.json").write_bytes(encode(rows))
    blockers = [f for row in rows for f in row.get("findings", []) if f["decision"] == "block"]
    require(not blockers, f"{len(blockers)} blocking findings, see private reviews.json")
    return rows


def support_index(folder):
    path = folder / "index.json"
    require(not folder.is_symlink() and not path.is_symlink(), "linked support folder or index")
    require(path.is_file(), "missing support index")
    index = read(path)
    require(isinstance(index, dict), "expected a filename to digest mapping")
    for name, expected in index.items():
        check_sbom_name(name)
        require(isinstance(expected, str) and re.fullmatch(DIGEST, expected),
                f"{name}: expected a lowercase SHA-256 digest")
    require(set(index) == {p.name for p in folder.glob("*.cdx.json")}, "support index mismatch")
    return index


def check_enrolled(path, expected):
    require(path.is_file() and not path.is_symlink() and digest(path) == expected,
            "support digest mismatch")


def rescan(path, expected, evidence, threshold):
    check_enrolled(path, expected)
    bom = read(path)
    require(bom["bomFormat"] == "CycloneDX" and any(p.get("purl") for p in bom["components"])
            and {"name": "releasekit:mode", "value": "candidate"} in
            bom["metadata"]["component"]["properties"], "expected a candidate SBOM")
    report = scan_sbom(path, evidence / (path.name + ".grype.json"), private=True)
    rows = findings(report, threshold)
    check_enrolled(path, expected)
    (evidence / (path.name + ".review.json")).write_bytes(encode(rows))
    require(not any(f["decision"] == "block" for f in rows), BLOCKED)
    return rows


def monitor(folder, evidence, threshold, on_complete=None):
    """Recheck supported public release SBOMs. Never inherit past waivers.

    on_complete runs once all evidence is written. It returns further reasons to fail.
    """
    index = support_index(folder)
    if not index:
        return 0
    require(not evidence.exists() and not evidence.is_symlink(),
            "monitor output already exists, choose a new --out")
    evidence.mkdir(parents=True, exist_ok=False, mode=0o700)
    failures = {}
    for name, expected in sorted(index.items()):
        try:
            rows = rescan(folder / name, expected, evidence, threshold)
            print(f"{name}: {len(rows)} Grype {'match' if len(rows) == 1 else 'matches'}")
        except (OSError, ValueError, LookupError, TypeError, AttributeError, RecursionError,
                subprocess.SubprocessError) as err:
            reason = failures[name] = str(err)
            if reason not in SAFE_FAILURES:
                reason = "scan failed, see the private summary.json"
            print(f"{name}: {reason}")
    (evidence / "summary.json").write_bytes(encode({
        "block_at": threshold, "releases": index, "failures": failures,
    }))
    problems = [f"follow up on {len(failures)} supported release(s)"] if failures else []
    if on_complete:
        problems += on_complete()
    require(not problems, "; ".join(problems))
    return len(index)
