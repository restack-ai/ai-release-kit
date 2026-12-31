"""Match reviewed OpenVEX statements to exact scanner hits. A claim never waives a finding."""
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote
from uuid import NAMESPACE_URL, uuid5

from .core import DIGEST, GateError, encode, exact, label, read, require, sha

CONTEXT = "https://openvex.dev/ns/v0.2.0"
DRAFT_AUTHOR = "REVIEW-REQUIRED"
REVIEW_PERIOD = timedelta(days=90)
LAST_VERSION = 2**53 - 1  # JSON readers may round larger integers.
NIH = "nih:sha-256;"
URN = r"urn:uuid:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
RFC3339 = (r"[0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?"
           r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])")
STATUS_FIELDS = {"affected": " action_statement", "not_affected": " justification",
                 "fixed": "", "under_investigation": ""}
JUSTIFICATIONS = ("component_not_present", "vulnerable_code_not_present",
                  "vulnerable_code_not_in_execute_path",
                  "vulnerable_code_cannot_be_controlled_by_adversary",
                  "inline_mitigations_already_exist")
NOTES = ("status_notes", "action_statement", "impact_statement")
PURL = (r"pkg:[a-z][a-z0-9.+-]*/(?:@?[^@/?#]+/)*([^@/?#]+)@([^@/?#]+)"
        r"(?:\?(?!(?:[^#]*&)?vers=)[^#]+)?(?:#.+)?")
URI = r"(?:[A-Za-z0-9._~!$&'()+,;:=@/?#-]|%[0-9A-Fa-f]{2})+"
SELECTOR = r"(?i)^(?:[~^]|vers:|latest$)|[\s<>=|,\[\]]|(?:^|\.)x(?:\.|$)"


def check_purl(purl):
    match = isinstance(purl, str) and re.fullmatch(URI, purl) and re.fullmatch(PURL, purl)
    text, name, version = map(unquote, match.group(0, 1, 2)) if match else ("", "", "")
    # unquote replaces invalid UTF-8 with U+FFFD.
    require(name.strip() and text.isprintable() and not re.search("[*\ufffd]", text) and
            "@" not in name + version and not re.search(SELECTOR, version),
            "expected an exact versioned package URL")


def check_key(advisory, purl):
    label(advisory, "advisory ID")
    require("*" not in advisory, "invalid advisory ID")
    check_purl(purl)


def moment(value):
    """Parse an RFC 3339 time to UTC. Digits past microseconds are dropped."""
    require(isinstance(value, str) and re.fullmatch(RFC3339, value),
            "timestamp must be RFC 3339 with Z or an offset")
    try:
        return datetime.fromisoformat(value).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise GateError("timestamp is not a real date") from None


def utc(when):
    return when.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def only(value, name):
    require(isinstance(value, list) and len(value) == 1, f"{name} must hold exactly one entry")
    return value[0]


def nih_digest(value, name):
    require(isinstance(value, str) and re.fullmatch(NIH + DIGEST, value), f"invalid {name} @id")
    return value.removeprefix(NIH)


def check_statement(item, issued):
    require(isinstance(item, dict), "expected an object")
    status = item.get("status")
    require(isinstance(status, str) and status in STATUS_FIELDS, "invalid status")
    fields = "@id timestamp vulnerability products status status_notes" + STATUS_FIELDS[status]
    if status == "not_affected" and "impact_statement" in item:
        fields += " impact_statement"
    exact(item, fields, status)
    nih_digest(item["@id"], "statement")
    require(moment(item["timestamp"]) <= issued, "timestamp is later than the document")
    exact(item["vulnerability"], "name", "vulnerability")
    product = only(item["products"], "products")
    exact(product, "@id subcomponents", "product")
    package = only(product["subcomponents"], "subcomponents")
    exact(package, "@id", "subcomponent")
    advisory, purl = item["vulnerability"]["name"], package["@id"]
    check_key(advisory, purl)
    for name in NOTES:
        if name in item:
            note = item[name]
            require(isinstance(note, str) and note.strip() and note.isprintable(),
                    f"{name} must be nonblank printable text")
    require(len(item["status_notes"]) <= 500, "status_notes exceeds 500 characters")
    require(status != "not_affected" or item["justification"] in JUSTIFICATIONS,
            "invalid justification")
    return nih_digest(product["@id"], "product"), advisory, purl


def load(path, as_of):
    try:
        if path.is_symlink() or not path.is_file():
            raise OSError
        doc = read(path)
    except OSError:
        raise GateError("file is missing, unreadable or not a regular file") from None
    except (ValueError, RecursionError):
        raise GateError("expected a regular UTF-8 JSON file without duplicate keys") from None
    exact(doc, "@context @id author timestamp version statements", "document")
    require(doc["@context"] == CONTEXT, "invalid @context")
    require(isinstance(doc["@id"], str) and re.fullmatch(URN, doc["@id"]), "invalid document @id")
    label(doc["author"], "author")
    require(DRAFT_AUTHOR not in doc["author"].upper(), "author still marks an unreviewed draft")
    issued = moment(doc["timestamp"])
    require(issued <= as_of, "timestamp is in the future")
    require(type(doc["version"]) is int and 0 < doc["version"] <= LAST_VERSION, "invalid version")
    require(isinstance(doc["statements"], list) and doc["statements"], "statements required")
    claims = {}
    for index, item in enumerate(doc["statements"]):
        try:
            key = check_statement(item, issued)
            require(key not in claims, "duplicate SBOM, advisory and package")
        except GateError as err:
            raise GateError(f"statements[{index}]: {err}") from None
        claims[key] = item
    return doc, claims


def observation(key, rows):
    facts = {(row["severity"], tuple(sorted(set(row["fix_versions"])))) for row in rows}
    return NIH + sha(encode([*key, sorted(facts)]))


def pending(key, observed, as_of):
    sbom, advisory, purl = key
    return {"@id": observed, "timestamp": utc(as_of), "vulnerability": {"name": advisory},
            "products": [{"@id": NIH + sbom, "subcomponents": [{"@id": purl}]}],
            "status": "under_investigation", "status_notes": ""}


def assess(releases, path, as_of):
    """Annotate the releases and their findings in place. Return the file state, next draft and current review."""
    hits = {}
    for release in releases:
        rows = release["findings"]
        for row in rows:
            row.update(status="unreviewed", review=None)
        try:
            for row in rows:
                check_key(row["id"], row["purl"])
        except GateError as err:
            release.update(result="error", error=str(err))
            continue
        for row in rows:
            hits.setdefault((release["sbom_sha256"], row["id"], row["purl"]), []).append(row)

    vex = {"state": "absent", "author": None, "version": None, "error": None, "unmatched": []}
    observed = {key: observation(key, rows) for key, rows in hits.items()}
    doc, claims, fresh, expiry = None, {}, set(), {}
    if path is not None:
        try:
            doc, claims = load(path, as_of)
            expiry = {key: moment(item["timestamp"]) + REVIEW_PERIOD for key, item in claims.items()}
            fresh = {key for key, item in claims.items()
                     if item["@id"] == observed.get(key) and as_of < expiry[key]}
            require(doc["version"] < LAST_VERSION or hits.keys() <= fresh,
                    "version limit reached, start a new document")
        except GateError as err:
            vex.update(state="rejected", error=str(err))
            return vex, None, None
        unmatched = [{"sbom_sha256": sbom, "id": advisory, "purl": purl}
                     for sbom, advisory, purl in sorted(claims.keys() - hits.keys())]
        vex.update(state="accepted", author=doc["author"], version=doc["version"], unmatched=unmatched)

    for key, item in claims.items():
        for row in hits.get(key, []):
            row.update(status=item["status"] if key in fresh else "stale", review={
                "status": item["status"], "timestamp": item["timestamp"], "expires": utc(expiry[key]),
                "justification": item.get("justification"), **{name: item.get(name) for name in NOTES}})

    draft = None
    if hits.keys() - fresh:
        draft = {"@context": CONTEXT,
                 "@id": doc["@id"] if doc else uuid5(NAMESPACE_URL, encode(sorted(hits)).decode()).urn,
                 "author": DRAFT_AUTHOR, "timestamp": utc(as_of),
                 "version": doc["version"] + 1 if doc else 1,
                 "statements": [claims[key] if key in fresh else pending(key, observed[key], as_of)
                                for key in sorted(hits)]}
    return vex, draft, doc if doc and len(fresh) == len(claims) else None
