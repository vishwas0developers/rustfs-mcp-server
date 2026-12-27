#!/usr/bin/env python3
"""Black-box check of the read stage: TLS trust, certificate pinning and read-only refusal.

Drives the built binary over MCP stdio against a fake HTTPS S3 endpoint on
127.0.0.1. Needs `openssl` on PATH. Run after `cargo build --release --locked`:

    python tests/stage_read.py
"""

import hashlib
import http.server
import json
import os
import pathlib
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXE = ".exe" if os.name == "nt" else ""
BINARY = os.environ.get("RUSTFS_MCP_BIN") or str(ROOT / "target" / "release" / f"rustfs-mcp{EXE}")
SECRET = "ZZTEST-SECRET-DO-NOT-PRINT"
BUCKETS = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
    b"<Owner><ID>zz</ID></Owner><Buckets><Bucket><Name>zz-test-bucket</Name>"
    b"<CreationDate>2026-01-01T00:00:00.000Z</CreationDate></Bucket></Buckets>"
    b"</ListAllMyBucketsResult>"
)


def make_cert(directory, name, ca="FALSE", san="IP:127.0.0.1"):
    key, cert = directory / f"{name}.key", directory / f"{name}.pem"
    command = [
        shutil.which("openssl") or "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-nodes", "-subj", "/CN=127.0.0.1",
        "-not_before", "20260101000000Z", "-not_after", "20990101000000Z",
        "-keyout", str(key), "-out", str(cert),
        "-addext", f"basicConstraints=critical,CA:{ca}",
    ]
    if san:
        command += ["-addext", f"subjectAltName={san}"]
    subprocess.run(command, check=True, capture_output=True)
    return cert, key


def fingerprint(cert):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()


class FakeS3:
    """HTTPS endpoint that records the method of every request it receives."""

    def __init__(self, cert, key):
        seen = self.requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self):
                seen.append(self.command)
                self.send_response(200)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(BUCKETS)))
                self.end_headers()
                self.wfile.write(BUCKETS)

            do_GET = do_PUT = do_POST = do_DELETE = do_HEAD = answer

            def log_message(self, *args):
                pass

        class Server(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass  # refused handshakes are the point of half the cases

        self.server = Server(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def clean_env(endpoint, ca_file):
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith(("AWS_", "RUSTFS_", "SSL_CERT_", "RUST_LOG"))
        and not k.upper().endswith("_PROXY")
    }
    env.update(
        AWS_ACCESS_KEY_ID="ZZTESTKEY",
        AWS_SECRET_ACCESS_KEY=SECRET,
        AWS_ENDPOINT_URL=endpoint,
        RUSTFS_MCP_READ_ONLY="true",
    )
    if ca_file:
        env["SSL_CERT_FILE"] = str(ca_file)
    return env


def call_tools(endpoint, ca_file, calls, command=(BINARY,), **extra_env):
    """Run one server process, make the calls in order, return the raw replies."""
    process = subprocess.Popen(
        list(command), env={**clean_env(endpoint, ca_file), **extra_env}, text=True, encoding="utf-8",
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    watchdog = threading.Timer(120, process.kill)
    watchdog.start()

    def send(message):
        process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        process.stdin.flush()

    def reply(wanted):
        while line := process.stdout.readline():
            message = json.loads(line)
            if message.get("id") == wanted:
                return message
        raise AssertionError("server closed its output")

    try:
        send({"id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "stage-read-test", "version": "1"}}})
        reply(0)
        send({"method": "notifications/initialized"})
        replies = []
        for number, (name, arguments) in enumerate(calls, 1):
            send({"id": number, "method": "tools/call",
                  "params": {"name": name, "arguments": arguments}})
            replies.append(reply(number))
        return replies
    finally:
        watchdog.cancel()
        process.kill()
        process.communicate()


class StageReadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.dir = pathlib.Path(cls.temp.name)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def list_buckets(self, server_cert, trusted):
        fake = FakeS3(*server_cert)
        try:
            (reply,) = call_tools(fake.url, trusted, [("list_buckets", {})])
            return json.dumps(reply), fake.requests
        finally:
            fake.close()

    def assert_refused(self, server_cert, trusted):
        reply, requests = self.list_buckets(server_cert, trusted)
        self.assertNotIn("zz-test-bucket", reply)
        self.assertIn("Failed to list", reply)
        self.assertEqual(requests, [], "no HTTP request may cross a refused handshake")

    def test_right_certificate_is_trusted(self):
        cert = make_cert(self.dir, "good")
        reply, requests = self.list_buckets(cert, cert[0])
        self.assertIn("zz-test-bucket", reply)
        self.assertEqual(requests, ["GET"])

    def test_different_certificate_is_refused(self):
        self.assert_refused(make_cert(self.dir, "server"), make_cert(self.dir, "other")[0])

    def test_no_setting_is_refused(self):
        self.assert_refused(make_cert(self.dir, "unset"), None)

    def test_ca_true_self_signed_server_certificate_is_refused(self):
        cert = make_cert(self.dir, "ca-true", ca="TRUE")
        self.assert_refused(cert, cert[0])

    def test_certificate_without_ip_san_is_refused(self):
        cert = make_cert(self.dir, "no-san", san="DNS:localhost")
        self.assert_refused(cert, cert[0])

    def test_read_only_refuses_writes_and_admin_before_any_request(self):
        cert = make_cert(self.dir, "readonly")
        fake = FakeS3(*cert)
        target = self.dir / "downloaded"
        object_args = {"bucket_name": "zz-test-bucket", "object_key": "k"}
        calls = [
            ("create_bucket", {"bucket_name": "zz-new"}),
            ("delete_object", object_args),
            ("upload_content", {**object_args, "content": "x"}),
            ("upload_file", {**object_args, "local_file_path": str(cert[0])}),
            ("presigned_url", {**object_args, "operation": "get"}),
            ("get_object", {**object_args, "mode": "download", "local_path": str(target)}),
            ("get_object_torrent", {**object_args, "local_path": str(target)}),
            ("admin_server_info", {}),
        ]
        try:
            replies = call_tools(fake.url, cert[0], calls)
        finally:
            fake.close()
        for (name, _), reply in zip(calls, replies):
            with self.subTest(tool=name):
                message = reply.get("error", {}).get("message", "")
                self.assertRegex(message, "read-only mode|admin API tools are disabled")
        self.assertEqual(fake.requests, [])
        self.assertFalse(target.exists())

    def test_launcher_forces_read_only_and_admin_off(self):
        cert = make_cert(self.dir, "launcher")
        fake = FakeS3(*cert)
        try:
            replies = call_tools(
                fake.url, cert[0],
                [("list_buckets", {}), ("create_bucket", {"bucket_name": "zz-new"}), ("admin_server_info", {})],
                command=("node", str(ROOT / "launch.js")),
                RUSTFS_MCP_TLS_FINGERPRINT=fingerprint(cert[0]),
                RUSTFS_MCP_READ_ONLY="false", RUSTFS_MCP_ENABLE_ADMIN="true",
            )
        finally:
            fake.close()
        self.assertIn("zz-test-bucket", json.dumps(replies[0]))
        self.assertIn("read-only mode", replies[1]["error"]["message"])
        self.assertIn("admin API tools are disabled", replies[2]["error"]["message"])
        self.assertEqual(fake.requests, ["GET"])

    def test_launcher_write_mode_limits_deletes_and_local_paths(self):
        cert = make_cert(self.dir, "write")
        allowed = self.dir / "allowed"
        allowed.mkdir()
        inside = allowed / "up.txt"
        inside.write_text("x")
        outside = self.dir / "outside.txt"
        outside.write_text("x")
        object_args = {"bucket_name": "zz-test-bucket", "object_key": "k"}
        upload = lambda path: ("upload_file", {**object_args, "local_file_path": str(path)})
        download = lambda path: ("get_object", {**object_args, "mode": "download", "local_path": str(path)})
        delete = ("delete_object", object_args)

        def run(calls, **env):
            fake = FakeS3(*cert)
            try:
                replies = call_tools(
                    fake.url, cert[0], calls, command=("node", str(ROOT / "launch.js")),
                    RUSTFS_MCP_TLS_FINGERPRINT=fingerprint(cert[0]),
                    **{"RUSTFS_MCP_READ_ONLY": "false", **env},
                )
            finally:
                fake.close()
            return [json.dumps(reply) for reply in replies], fake.requests

        replies, requests = run(
            [delete, ("admin_add_user", {}), upload(outside), download(inside)],
            RUSTFS_MCP_WRITE="true", RUSTFS_MCP_LOCAL_DIR=str(allowed),
        )
        self.assertIn("RUSTFS_MCP_DELETE=true", replies[0])
        self.assertIn("RUSTFS_MCP_DELETE=true", replies[1])
        self.assertIn("outside RUSTFS_MCP_LOCAL_DIR", replies[2])
        self.assertIn("never overwritten", replies[3])
        self.assertEqual(requests, [])

        _, requests = run(
            [upload(inside)], RUSTFS_MCP_WRITE="TRUE", RUSTFS_MCP_LOCAL_DIR=str(allowed))
        self.assertEqual(requests, ["PUT"])

        replies, requests = run([upload(inside)], RUSTFS_MCP_WRITE="true")
        self.assertIn("until RUSTFS_MCP_LOCAL_DIR is set", replies[0])
        self.assertEqual(requests, [])

        _, requests = run([delete], RUSTFS_MCP_WRITE="true", RUSTFS_MCP_DELETE="true")
        self.assertEqual(requests, ["DELETE"])

        replies, requests = run([delete], RUSTFS_MCP_WRITE="1", RUSTFS_MCP_DELETE="true")
        self.assertIn("read-only mode", replies[0])
        self.assertEqual(requests, [])

    def test_launcher_refuses_to_start_without_a_pin(self):
        result = subprocess.run(
            ["node", str(ROOT / "launch.js")], env=clean_env("https://127.0.0.1:9", None),
            input="", capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("RUSTFS_MCP_TLS_FINGERPRINT", result.stderr)

    # One tool per client a read-only server sends requests with: S3, the
    # signed extension client, S3 Vectors.
    PINNED_CALLS = [
        ("list_buckets", {}),
        ("get_bucket_replication_metrics", {"bucket_name": "zz-test-bucket"}),
        ("list_vector_buckets", {}),
    ]

    def test_pin_accepts_ca_true_certificate_on_every_client_and_ignores_proxies(self):
        cert = make_cert(self.dir, "pinned", ca="TRUE")
        digest = fingerprint(cert[0])
        colons = ":".join(digest[i:i + 2] for i in range(0, 64, 2)).upper()
        for value in (digest, colons):
            fake = FakeS3(*cert)
            try:
                replies = call_tools(
                    fake.url, None, self.PINNED_CALLS, RUSTFS_MCP_TLS_FINGERPRINT=value,
                    HTTP_PROXY="http://127.0.0.1:9", HTTPS_PROXY="http://127.0.0.1:9",
                    ALL_PROXY="http://127.0.0.1:9",
                )
            finally:
                fake.close()
            self.assertIn("zz-test-bucket", json.dumps(replies[0]))
            self.assertEqual(len(fake.requests), len(self.PINNED_CALLS), fake.requests)

    def test_pin_refuses_a_lookalike_certificate_before_any_request(self):
        real = make_cert(self.dir, "real", ca="TRUE")
        # Same subject, SAN and dates; only the key differs. Trusting it through
        # SSL_CERT_FILE as well must not get it past the pin.
        fake_cert = make_cert(self.dir, "lookalike", ca="FALSE")
        fake = FakeS3(*fake_cert)
        try:
            replies = call_tools(
                fake.url, fake_cert[0], self.PINNED_CALLS,
                RUSTFS_MCP_TLS_FINGERPRINT=fingerprint(real[0]),
            )
        finally:
            fake.close()
        listing, metrics, vectors = (json.dumps(reply) for reply in replies)
        self.assertNotIn("zz-test-bucket", listing)
        self.assertIn("ApplicationVerificationFailure", listing)
        self.assertIn("ApplicationVerificationFailure", metrics)
        self.assertIn("Failed to list vector buckets", vectors)
        self.assertEqual(fake.requests, [])

    def test_bad_pin_or_plain_http_refuses_to_start(self):
        good = "ab" * 32
        for endpoint, value in (
            ("https://127.0.0.1:9", ""),
            ("https://127.0.0.1:9", "abcd"),
            ("https://127.0.0.1:9", "zz" * 32),
            ("http://127.0.0.1:9", good),
        ):
            with self.subTest(endpoint=endpoint, value=value):
                env = {**clean_env(endpoint, None), "RUSTFS_MCP_TLS_FINGERPRINT": value}
                result = subprocess.run([BINARY], env=env, input="", capture_output=True,
                                        text=True, encoding="utf-8", timeout=30)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("RUSTFS_MCP_TLS_FINGERPRINT", result.stderr)

    def test_help_does_not_print_credentials_from_the_environment(self):
        env = clean_env("https://user:pw-in-url@127.0.0.1:9", None)
        env["AWS_SESSION_TOKEN"] = "ZZTEST-TOKEN"
        output = subprocess.run([BINARY, "--help"], env=env, capture_output=True, text=True,
                                encoding="utf-8", check=True).stdout
        for value in (SECRET, "ZZTESTKEY", "ZZTEST-TOKEN", "pw-in-url"):
            self.assertNotIn(value, output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
