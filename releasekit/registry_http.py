import hashlib
import json
import re
import ssl
import time
from contextlib import closing, contextmanager
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from urllib.parse import urljoin, urlsplit

from .core import DIGEST, GateError, require, unique_keys
from .sources import COMMIT, LFS

HUB = {"huggingface.co"}
HUB_CDN = {"us.aws.cdn.hf.co", "us.gcp.cdn.hf.co", "cas-bridge.xethub.hf.co",
           "cdn-lfs-us-1.hf.co", "cdn-lfs-eu-1.hf.co"}
MAX_REQUESTS = 5
MAX_JSON = 8 * 1024 * 1024
CHUNK = 1024 * 1024
IDLE_SECONDS = 30
METADATA_SECONDS = 60
DOWNLOAD_SECONDS = 4 * 60 * 60


def _connect(url, token, hosts):
    require(isinstance(url, str) and re.fullmatch(r"[!-~]+", url) and
            "#" not in url and "\\" not in url, "invalid registry URL")
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise GateError("invalid registry URL") from None
    require(host and "@" not in parts.netloc, "invalid registry URL")
    tls = parts.scheme == "https"
    require(tls or parts.scheme == "http" and host == "127.0.0.1" and token is None,
            "use HTTPS, or 127.0.0.1 without a token")
    require(hosts is None or port in (None, 443) and host in hosts,
            "Hub address is not approved")
    path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    if tls:
        return path, HTTPSConnection(host, 443 if port is None else port, timeout=IDLE_SECONDS,
                                     context=ssl.create_default_context())
    return path, HTTPConnection(host, 80 if port is None else port, timeout=IDLE_SECONDS)


def _attempt(message, call, *args, **kwargs):
    try:
        return call(*args, **kwargs)
    except (OSError, HTTPException, ValueError, RecursionError):
        raise GateError(message) from None


def _length(response):
    lengths = response.headers.get_all("Content-Length", [])
    codings = response.headers.get_all("Transfer-Encoding", [])
    encodings = response.headers.get_all("Content-Encoding", [])
    require([c.lower() for c in encodings] in ([], ["identity"]) and
            [c.lower() for c in codings] in ([], ["chunked"]) and
            len(lengths) + len(codings) <= 1 and
            all(re.fullmatch(r"[0-9]{1,15}", n) for n in lengths),
            "unsupported registry response framing")
    return int(lengths[0]) if lengths else None


@contextmanager
def _get(url, token, hub=False):
    require(token is None or isinstance(token, str) and
            re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token), "invalid bearer token")
    hosts = HUB if hub else None
    for _ in range(MAX_REQUESTS if hub else 1):
        path, connection = _connect(url, token, hosts)
        if hub and connection.host not in HUB:
            token = None
        headers = {} if token is None else {"Authorization": "Bearer " + token}
        with closing(connection):
            _attempt("registry connection failed", connection.request, "GET", path, headers=headers)
            with _attempt("registry connection failed", connection.getresponse) as response:
                if not hub or response.status not in (301, 302, 303, 307, 308):
                    require(response.status == 200, f"registry returned HTTP {response.status}")
                    yield response, _length(response)
                    return
                locations = response.headers.get_all("Location", [])
        require(len(locations) == 1, "invalid registry redirect")
        url = _attempt("invalid registry redirect", urljoin, url, locations[0])
        hosts = HUB | HUB_CDN
    raise GateError("too many registry redirects")


def _chunks(response, declared, limit, seconds):
    deadline = time.monotonic() + seconds
    total = 0
    while chunk := _attempt("registry transfer failed", response.read1, CHUNK):
        total += len(chunk)
        require(total <= limit, "registry response is too large")
        require(time.monotonic() < deadline, "registry transfer timed out")
        yield chunk
    require(declared in (None, total), "truncated registry response")


def metadata(url, token=None):
    with _get(url, token) as (response, declared):
        require(response.headers.get_content_type() == "application/json",
                "registry metadata is not JSON")
        data = b"".join(_chunks(response, declared, MAX_JSON, METADATA_SECONDS))
    message = "registry metadata is not a strict JSON object"
    value = _attempt(message, lambda: json.loads(
        data.decode(), object_pairs_hook=unique_keys,
        parse_constant=lambda _: require(False, message)))
    require(isinstance(value, dict), message)
    return value


def download(url, target, *, token=None, hub=False, size=None, sha256=None, blob=None,
             lookup_size=None):
    require(size is None or type(size) is int and size > 0, "invalid expected size")
    for value, pattern in ((sha256, DIGEST), (blob, COMMIT)):
        require(value is None or isinstance(value, str) and re.fullmatch(pattern, value),
                "invalid expected digest")
    output = target.open("xb")
    try:
        with output, _get(url, token, hub) as (response, declared):
            expected = size if size is not None else declared
            if expected is None and lookup_size is not None:
                expected = lookup_size()
            require(type(expected) is int and expected > 0 and declared in (None, expected),
                    "registry size is missing, empty or inconsistent")
            content = hashlib.sha256()
            git = blob and hashlib.sha1(b"blob %d\0" % expected, usedforsecurity=False)
            total, head = 0, b""
            for chunk in _chunks(response, declared, expected, DOWNLOAD_SECONDS):
                output.write(chunk)
                content.update(chunk)
                if git:
                    git.update(chunk)
                total += len(chunk)
                head += chunk[:len(LFS) - len(head)]
            require(total == expected, "truncated registry response")
            require(head != LFS, "Git LFS pointer found, materialized bytes required")
            require(sha256 in (None, content.hexdigest()), "SHA-256 mismatch")
            require(not git or blob == git.hexdigest(), "Git blob ID mismatch")
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return total, content.hexdigest()
