"""CI companion. Load pinned upstream schemas from disk or over HTTPS."""
import argparse
import hashlib
import json
from pathlib import Path
from urllib.request import urlopen

from jsonschema import Draft7Validator
from referencing import Registry, Resource

REV = "52dc6af1178c975df9b4e880ed34fee682daa7de"
ROOT = f"https://raw.githubusercontent.com/CycloneDX/specification/{REV}/schema/"
HASHES = {
    "bom-1.6.schema.json": "18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d",
    "spdx.schema.json": "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359",
}


def fetch(name, directory):
    if directory:
        raw = (directory / name).read_bytes()
    else:
        with urlopen(ROOT + name, timeout=30) as response:
            raw = response.read()
    if hashlib.sha256(raw).hexdigest() != HASHES[name]:
        raise ValueError("Unexpected schema digest for " + name)
    return json.loads(raw)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("bom", type=Path)
    parser.add_argument("--schemas", type=Path)
    args = parser.parse_args()
    schema, spdx = (fetch(n, args.schemas) for n in HASHES)
    registry = Registry().with_resource(spdx["$id"], Resource.from_contents(spdx))
    document = json.loads(args.bom.read_bytes())
    if document.get("specVersion") != "1.6":
        raise ValueError("Expected a CycloneDX 1.6 document")
    Draft7Validator(schema, registry=registry).validate(document)
    print(f"{args.bom} conforms to the CycloneDX 1.6 JSON schema")


if __name__ == "__main__":
    main()
