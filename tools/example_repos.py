"""Create an offline product repository and two independently versioned sources."""
import argparse
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from releasekit.core import encode, load_project, require

FIXTURE = ROOT / "examples" / "linear"


def git(repo, *args):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_ATTR_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
    for role in ("AUTHOR", "COMMITTER"):
        env[f"GIT_{role}_NAME"] = "Release Kit Example"
        env[f"GIT_{role}_EMAIL"] = "maintainers@example.invalid"
        env[f"GIT_{role}_DATE"] = "2026-01-01T00:00:00+00:00"
    return subprocess.check_output(
        ["git", "-c", "core.autocrlf=false", "-c", f"core.attributesFile={os.devnull}",
         "-c", f"core.excludesFile={os.devnull}", *args],
        cwd=repo, env=env, text=True,
    ).strip()


def commit(repo, message):
    git(repo, "init", "--quiet", "--initial-branch=main", "--object-format=sha1", "--template=")
    git(repo, "config", "--local", "core.autocrlf", "false")
    git(repo, "add", "--chmod=-x", "--", ".")
    git(repo, "commit", "--quiet", "-m", message)
    return git(repo, "rev-parse", "HEAD")


def create(dest):
    manifest, _ = load_project(FIXTURE)
    require(not dest.resolve().is_relative_to(FIXTURE), "choose a directory outside the example")
    dest.mkdir(parents=True, exist_ok=False)
    repos, product = dest / "repos", dest / "product"
    plan = {key: manifest[key] for key in ("name", "version", "license", "supplier")}
    plan["sources"] = []
    for number, component in enumerate(manifest["components"], start=1):
        key = component["id"]
        repo = repos / key
        repo.mkdir(parents=True)
        (repo / "component.json").write_bytes(encode(component))
        shutil.copytree(FIXTURE / "payload" / key, repo / "files", copy_function=shutil.copyfile)
        revision = commit(repo, f"Stage {key} {component['version']}")
        # Local labels only. No network operations occur in this example.
        remote = f"example/{key}"
        git(repo, "remote", "add", "origin", f"https://github.com/{remote}.git")
        plan["sources"].append({
            "id": key, "repository": remote, "commit": revision, "path": ".",
            "version": component["version"], "review": f"DEMO-REVIEW-{number:02d}",
        })
        print(key, revision)
    product.mkdir()
    shutil.copyfile(FIXTURE / "policy.json", product / "policy.json")
    sources = product / "sources.json"
    sources.write_bytes(encode(plan))
    print("product", commit(product, f"Select components for {plan['version']}"))
    git(product, "tag", plan["version"])
    output = dest / "result"
    archive = output / "demo" / "bundle" / f"{plan['name']}-{plan['version']}-demo.zip"
    cmd = ["python3", "-m", "releasekit", "--sources", str(sources), "--repos", str(repos),
           "--out", str(output)]
    print("\nFrom the kit root, run these offline commands in a POSIX shell.")
    print(shlex.join([*cmd, "demo"]))
    print(shlex.join([*cmd, "verify", "--demo", str(archive)]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dest", type=Path, default=Path("out/example"),
                        help="fresh destination for the three local repositories")
    try:
        create(parser.parse_args().dest)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"STOP: {exc}")
