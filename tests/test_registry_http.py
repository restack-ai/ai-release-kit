import json
import os
import shutil
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import traceback
import unittest
from http.client import HTTPConnection, HTTPResponse, HTTPSConnection
from pathlib import Path
from unittest.mock import patch

from releasekit import registry_http
from releasekit.core import GateError
from releasekit.registry_http import download, metadata
from releasekit.registry import fetch_model, pin_model
from test_release import EXAMPLE

PRIVATE = "s3cr3t"
QUERY = "?sig=" + PRIVATE
BODY = b"synthetic weights\n"
SHA256 = "4ef9399880d66d76353505696f6078e254db0f914949aea41117d8baae072a8f"
BLOB = "932f774cbb5a7a15405eccafd2bf838985ed6065"
HUB = "https://huggingface.co"
CDN = "https://us.aws.cdn.hf.co"
JSON = "Content-Type: application/json"


def reply(body=BODY, *headers, status="200 OK", length=True):
    lines = ["HTTP/1.1 " + status, *headers]
    if length:
        lines.append(f"Content-Length: {len(body)}")
    return "\r\n".join(lines).encode() + b"\r\n\r\n" + body


def chunked(*parts, end=b"0\r\n\r\n"):
    framed = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in parts) + end
    return reply(framed, "Transfer-Encoding: chunked", length=False)


def redirect(location, status="302 Found"):
    return reply(PRIVATE.encode(), "Location: " + location, status=status)


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        path = self.rfile.readline().split()[1].decode()
        headers = {}
        while line := self.rfile.readline().strip():
            name, value = line.decode().split(": ", 1)
            headers[name.lower()] = value
        self.server.seen.append((headers["host"], path, headers.get("authorization")))
        answer = self.server.answers[path.split("?")[0]]
        try:
            if callable(answer):
                answer(self.wfile)
            else:
                self.wfile.write(answer)
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    block_on_close = False


class RegistryHttpTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.target = self.root / "weights"
        server = Server(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.answers, self.seen = {}, []
        self.server = server
        server.answers, server.seen = self.answers, self.seen
        self.port = server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"

        class Routed(HTTPConnection):
            default_port = 443

            def __init__(self, host, port, *, timeout, context):
                assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
                super().__init__(host, port, timeout=timeout)

            def connect(self):
                named, self.host, self.port = (self.host, self.port), *server.server_address
                super().connect()
                self.host, self.port = named

        https = patch.object(registry_http, "HTTPSConnection", Routed)
        https.start()
        self.addCleanup(https.stop)

    def refused(self, call, *args, **kwargs):
        with self.assertRaises(GateError) as caught:
            call(*args, **kwargs)
        report = "".join(traceback.format_exception(caught.exception))
        for private in (PRIVATE, str(self.port), "huggingface.co", "hf.co"):
            self.assertNotIn(private, report)
        self.assertEqual(list(self.root.iterdir()), [])

    def get(self, answer, **kwargs):
        self.answers["/file"] = answer
        return download(self.base + "/file" + QUERY, self.target, **kwargs)

    def test_verified_download(self):
        for name, answer, expected in (
                ("declared length", reply(), {}),
                ("chunked", chunked(BODY[:3], BODY[3:]), {"size": len(BODY)}),
                ("close delimited", reply(length=False), {"size": len(BODY)}),
                ("all checks", reply(), {"size": len(BODY), "sha256": SHA256, "blob": BLOB})):
            with self.subTest(name):
                self.assertEqual(self.get(answer, **expected), (len(BODY), SHA256))
                self.assertEqual(self.target.read_bytes(), BODY)
                self.target.unlink()

    def test_unknown_size_uses_a_listing_only_when_needed(self):
        calls = []

        def listed_size():
            calls.append("listed")
            return len(BODY)

        for response, options in ((reply(), {}), (chunked(BODY), {"size": len(BODY)}),
                                  (chunked(BODY), {})):
            self.assertEqual(self.get(response, lookup_size=listed_size, **options), (len(BODY), SHA256))
            self.target.unlink()
        self.assertEqual(calls, ["listed"])
        for bad in (None, False, 0, -1, "18", len(BODY) - 1, len(BODY) + 1):
            with self.subTest(bad=bad):
                self.refused(self.get, chunked(BODY), lookup_size=lambda value=bad: value)
        self.refused(self.get, chunked(BODY, end=b""), lookup_size=listed_size)

    def test_pin_and_restore_a_chunked_mlflow_artifact(self):
        project = self.root / "project"
        store = self.root / "store"
        shutil.copytree(EXAMPLE, project)
        body = (project / "payload/model/weights.json").read_bytes()
        uri = "mlflow-artifacts:/test/weights"
        version = {"name": "sample", "version": "1", "creation_timestamp": 101,
                   "status": "READY", "source": uri}
        listing = "/api/2.0/mlflow-artifacts/artifacts"
        file = {"path": "weights.json", "file_size": len(body), "is_dir": False}
        for path, data in (
            ("/api/2.0/mlflow/model-versions/get", {"model_version": version}),
            ("/api/2.0/mlflow/model-versions/get-download-uri", {"artifact_uri": uri}),
            (listing, {"files": [file]}),
        ):
            self.answers[path] = reply(json.dumps(data).encode(), JSON)
        self.answers[listing + "/test/weights/weights.json"] = chunked(body)
        with patch.dict(os.environ, {"MLFLOW_TRACKING_URI": self.base}):
            pin, _ = pin_model(project, "model", "models:/sample/1", "weights.json", store)
            self.assertEqual(pin["size"], len(body))
            blob = store / "blobs" / pin["sha256"]
            blob.unlink()
            component = json.loads((project / "release.json").read_bytes())["components"][1]
            before = self.seen.copy()
            with patch.dict(os.environ, {"MLFLOW_TRACKING_URI": "https://other.test",
                                         "MLFLOW_TRACKING_TOKEN": "synthetic"}):
                with self.assertRaisesRegex(GateError, "tracking server differs"):
                    fetch_model(component, store, auth=True)
                self.assertEqual(self.seen, before)
            self.assertTrue(fetch_model(component, store))
            self.assertEqual(blob.read_bytes(), body)
        self.assertEqual([p for _, p, _ in self.seen if p.startswith(listing + "?")],
                         [listing + "?path=test%2Fweights"])

    def test_server_that_keeps_the_connection_open(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def linger(stream):
            stream.write(reply())
            release.wait(10)
        self.assertEqual(self.get(linger), (len(BODY), SHA256))

    def test_bad_bytes_leave_nothing_behind(self):
        size = {"size": len(BODY)}
        pointer = b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"a" * 64 + b"\n"
        for name, answer, expected in (
                ("length differs from size", reply(BODY + b"x"), size),
                ("truncated", reply()[:-1], {}),
                ("short chunked", chunked(BODY[:-1]), size),
                ("cut chunked", chunked(BODY, end=b""), size),
                ("long chunked", chunked(BODY, b"x"), size),
                ("unknown size", chunked(BODY), {}),
                ("empty", reply(b""), {}),
                ("LFS pointer", reply(pointer), {}),
                ("LFS pointer in pieces", chunked(pointer[:9], pointer[9:]),
                 {"size": len(pointer)}),
                ("wrong SHA-256", reply(), {"sha256": "0" * 64}),
                ("wrong blob", reply(), {"blob": "0" * 40}),
                ("two lengths", reply(BODY, f"Content-Length: {len(BODY)}"), {}),
                ("signed length", reply(BODY, f"Content-Length: +{len(BODY)}", length=False), size),
                ("length and chunked", reply(chunked(BODY).split(b"\r\n\r\n", 1)[1],
                                             "Transfer-Encoding: chunked"), size),
                ("compressed", reply(BODY, "Content-Encoding: gzip"), {}),
                ("two encodings", reply(BODY, "Content-Encoding: identity", "Content-Encoding: gzip"), {}),
                ("partial content", reply(status="206 Partial Content"), {}),
                ("missing", reply(PRIVATE.encode(), status="404 " + PRIVATE), {}),
                ("not HTTP", PRIVATE.encode() + b"\r\n\r\n", {})):
            with self.subTest(name):
                self.refused(self.get, answer, **expected)

    def test_reject_inconsistent_length_before_reading_the_body(self):
        with patch.object(HTTPResponse, "read1", side_effect=AssertionError("read mismatched body")):
            self.refused(self.get, reply(), size=len(BODY) + 1)

    def test_invalid_expectations_send_nothing(self):
        for expected in ({"size": 0}, {"size": -1}, {"size": True}, {"size": "18"},
                         {"sha256": SHA256.upper()}, {"sha256": ""}, {"blob": "0" * 39}):
            with self.subTest(expected):
                self.refused(self.get, reply(), **expected)
        self.assertEqual(self.seen, [])

    def test_existing_target_is_kept(self):
        self.target.write_bytes(b"reviewed")
        link = self.root / "link"
        link.symlink_to(self.root / "absent")
        for target in (self.target, link):
            with self.assertRaises(FileExistsError):
                download(self.base + "/file", target)
        self.assertEqual(self.target.read_bytes(), b"reviewed")
        self.assertTrue(link.is_symlink())
        self.assertEqual(self.seen, [])

    def test_interruption_removes_the_partial_file(self):
        with patch.object(HTTPResponse, "read1", side_effect=[BODY[:3], KeyboardInterrupt]), \
                self.assertRaises(KeyboardInterrupt):
            self.get(reply())
        self.assertFalse(self.target.exists())

    def test_silent_and_slow_servers_time_out(self):
        def drip(stream):
            stream.write(reply(b"", length=False))
            for _ in range(50):
                stream.write(b"x")
                time.sleep(0.02)

        def stall(stream):
            release.wait(1)
            stream.write(reply())
        release = threading.Event()
        self.addCleanup(release.set)
        with patch.object(registry_http, "IDLE_SECONDS", 0.2):
            self.refused(self.get, stall)
        with patch.object(registry_http, "DOWNLOAD_SECONDS", 0.2):
            self.refused(self.get, drip, size=50)

    def test_metadata(self):
        self.answers["/api"] = reply(b'{"id": "m", "files": [1]}', JSON + "; charset=utf-8")
        self.assertEqual(metadata(HUB + "/api" + QUERY, PRIVATE), {"id": "m", "files": [1]})
        self.assertEqual(metadata(self.base + "/api"), {"id": "m", "files": [1]})
        self.assertEqual(self.seen, [("huggingface.co", "/api" + QUERY, "Bearer " + PRIVATE),
                                     (f"127.0.0.1:{self.port}", "/api", None)])

    def test_bad_metadata(self):
        private = PRIVATE.encode()
        for name, answer in (
                ("duplicate key", reply(b'{"%s": 1, "%s": 2}' % (private, private), JSON)),
                ("array", reply(b"[]", JSON)),
                ("malformed", reply(b'{"%s"' % private, JSON)),
                ("not a JSON number", reply(b'{"a": NaN}', JSON)),
                ("not UTF-8", reply(b'{"a": "\xff"}', JSON)),
                ("deep nesting", reply(b"[" * 200000, JSON)),
                ("truncated", reply(b'{"a": 1} ', JSON)[:-1]),
                ("HTML", reply(b"{}", "Content-Type: text/html")),
                ("no type", reply(b"{}")),
                ("redirect", redirect(HUB + "/other")),
                ("unauthorized", reply(b"{}", JSON, status="401 Unauthorized"))):
            with self.subTest(name):
                self.answers["/api"] = answer
                self.refused(metadata, HUB + "/api" + QUERY, PRIVATE)
        self.assertEqual({path for _, path, _ in self.seen}, {"/api" + QUERY})

    def test_metadata_size_limit(self):
        body = b'{"a": 1}'
        for answer in (reply(body, JSON), reply(body, JSON, length=False)):
            self.answers["/api"] = answer
            with patch.object(registry_http, "MAX_JSON", len(body)):
                self.assertEqual(metadata(self.base + "/api"), {"a": 1})
            with patch.object(registry_http, "MAX_JSON", len(body) - 1):
                self.refused(metadata, self.base + "/api")

    def test_unsafe_addresses_send_nothing(self):
        local = f"127.0.0.1:{self.port}/file"
        for url in (f"http://localhost:{self.port}/file", f"http://127.1:{self.port}/file",
                    "http://huggingface.co/file", "ftp://" + local, "//" + local,
                    f"http://{PRIVATE}@{local}", f"http://{local}#part", f"http://{local}#",
                    f"http://{local}\r\nX: y", f"http://{local} x", "http://127.0.0.1\\@" + local,
                    "http://127.0.0.1:99999/file", "https:///file", None):
            with self.subTest(url):
                self.refused(metadata, url)
                self.refused(download, url, self.target)
        for url in (self.base + "/file", "https://example.com/file", CDN + "/file",
                    HUB + ":8443/file", HUB + ".example.com/file"):
            with self.subTest(hub=url):
                self.refused(download, url, self.target, hub=True)
        self.assertEqual(self.seen, [])

    def test_token_needs_tls_and_one_safe_value(self):
        self.refused(metadata, self.base + "/api", PRIVATE)
        for token in ("", PRIVATE + "\r\nX: y", PRIVATE + " two", PRIVATE + "\u00e9", b"bytes"):
            with self.subTest(token):
                self.refused(metadata, HUB + "/api", token)
        self.assertEqual(self.seen, [])

    def test_hub_redirects_cannot_send_the_token_to_a_cdn_or_restore_it(self):
        self.answers |= {"/file": redirect("/cache" + QUERY, "307 Temporary Redirect"),
                         "/cache": redirect(CDN + "/bytes" + QUERY),
                         "/bytes": redirect(HUB + "/return"), "/return": reply()}
        self.assertEqual(download(HUB + "/file", self.target, token=PRIVATE, hub=True),
                         (len(BODY), SHA256))
        self.assertEqual(self.seen, [("huggingface.co", "/file", "Bearer " + PRIVATE),
                                     ("huggingface.co", "/cache" + QUERY, "Bearer " + PRIVATE),
                                     ("us.aws.cdn.hf.co", "/bytes" + QUERY, None),
                                     ("huggingface.co", "/return", None)])

    def test_unapproved_redirects_are_not_followed(self):
        self.answers["/next"] = reply()
        for location in ("http://huggingface.co/next", self.base + "/next", "//example.com/next",
                         "https://other.cdn.hf.co/next",
                         CDN + ":8443/next", f"https://{PRIVATE}@us.aws.cdn.hf.co/next",
                         CDN + "/next#part", "https://[::1/next", "/next x"):
            with self.subTest(location):
                self.answers["/file"] = redirect(location)
                self.refused(download, HUB + "/file", self.target, token=PRIVATE, hub=True)
        for answer in (reply(status="302 Found"), redirect("/next\r\nLocation: /next")):
            self.answers["/file"] = answer
            self.refused(download, HUB + "/file", self.target, hub=True)
        self.answers["/file"] = redirect("/next")
        self.refused(download, HUB + "/file", self.target)
        self.assertEqual({path for _, path, _ in self.seen}, {"/file"})

    def test_redirect_loop_is_bounded(self):
        self.answers["/file"] = redirect("/file")
        self.refused(download, HUB + "/file", self.target, hub=True)
        self.assertEqual(len(self.seen), 5)

    def test_ambient_proxy_and_credentials_are_ignored(self):
        netrc = Path(self.enterContext(tempfile.TemporaryDirectory())) / ".netrc"
        netrc.write_text(f"machine 127.0.0.1 login a password {PRIVATE}\n")
        netrc.chmod(0o600)
        proxy = "http://127.0.0.1:1"
        with patch.dict(os.environ, {
                "http_proxy": proxy, "HTTP_PROXY": proxy, "ALL_PROXY": proxy, "no_proxy": "",
                "HOME": str(netrc.parent), "NETRC": str(netrc), "HF_TOKEN": PRIVATE,
                "MLFLOW_TRACKING_TOKEN": PRIVATE}):
            self.assertEqual(self.get(reply()), (len(BODY), SHA256))
        self.assertEqual(self.seen[0][2], None)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required")
    def test_certificate_must_be_trusted(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        key, cert = folder / "key.pem", folder / "cert.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.base = self.base.replace("http:", "https:")
        with patch.object(registry_http, "HTTPSConnection", HTTPSConnection):
            self.refused(self.get, reply())
            self.assertEqual(self.seen, [])
            with patch.dict(os.environ, SSL_CERT_FILE=str(cert)):
                self.assertEqual(self.get(reply(), token=PRIVATE), (len(BODY), SHA256))


if __name__ == "__main__":
    unittest.main()
