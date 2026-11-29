"""Bounded HTTP reads with public synthetic bytes, never a transport fallback."""
from email.message import Message
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

from secure_release import project_ci as ci


class FragmentedResponse(io.BytesIO):
    def __init__(self, raw, *, fragment=65537, length=None):
        super().__init__(raw)
        self.fragment = fragment
        self.headers = {} if length is None else {"Content-Length": length}
        self.requests = []

    def read(self, size=-1):
        self.requests.append(size)
        return super().read(min(size, self.fragment))


class ApiTransportTests(unittest.TestCase):
    def fetch(self, response, **kwargs):
        with patch.object(ci.urllib.request, "build_opener") as build:
            build.return_value.open.return_value = response
            return ci.api("repos/dobord/synthetic/git/blobs/" + "a" * 40, "SYNTHETIC", **kwargs)

    def test_large_blob_json_is_read_through_short_reads(self):
        raw = json.dumps({"content": "A" * (17 * 1024**2)}).encode()
        response = FragmentedResponse(raw, length=str(len(raw)))
        self.assertEqual(json.loads(self.fetch(response, limit=len(raw))), json.loads(raw))
        self.assertGreater(len(response.requests), 2)
        self.assertLessEqual(max(response.requests), 1024**2)
        self.assertTrue(response.closed)

    def test_no_length_and_empty_response_require_eof(self):
        for raw in (b"", b"[]", b"PUBLIC_SYNTHETIC_BYTES"):
            response = FragmentedResponse(raw, fragment=1)
            with self.subTest(size=len(raw)):
                self.assertEqual(self.fetch(response, limit=len(raw) + 1), raw)
                self.assertEqual(len(response.requests), len(raw) + 1)

    def test_invalid_or_oversized_declared_lengths_fail_before_read(self):
        for length in ("-1", "1.0", " 2", "2, 2", "garbage", "9" * 100, "11"):
            response = FragmentedResponse(b"[]", length=length)
            with self.subTest(length=length), self.assertRaises(ValueError):
                self.fetch(response, limit=10)
            self.assertEqual(response.requests, [])
            self.assertTrue(response.closed)

    def test_early_eof_or_excess_body_fails_even_for_valid_json(self):
        for length in ("1", "3"):
            response = FragmentedResponse(b"[]", fragment=1, length=length)
            with self.subTest(length=length), self.assertRaisesRegex(ValueError, "length mismatch"):
                self.fetch(response, limit=10)
        with self.assertRaisesRegex(ValueError, "too large"):
            self.fetch(FragmentedResponse(b"01234567890", fragment=2), limit=10)

    def test_total_read_deadline_is_bounded(self):
        response = FragmentedResponse(b"[]", fragment=1)
        with patch.object(ci.time, "monotonic", side_effect=[0, 0, 181]), self.assertRaisesRegex(ValueError, "timed out"):
            self.fetch(response, limit=10)
        self.assertTrue(response.closed)

    def test_read_error_does_not_retry_or_use_another_transport(self):
        response = FragmentedResponse(b"[]")
        with patch.object(response, "read", side_effect=OSError("SYNTHETIC")), patch.object(ci.urllib.request, "urlopen") as fallback, self.assertRaises(OSError):
            self.fetch(response, limit=10)
        fallback.assert_not_called()
        self.assertTrue(response.closed)


class BlobRangeResponse(FragmentedResponse):
    def __init__(self, body, content_range, length, *, status=206, encoding=None):
        super().__init__(body, fragment=2)
        self.status = status
        self.headers = Message()
        self.headers["Content-Range"] = content_range
        self.headers["Content-Length"] = str(length)
        if encoding is not None:
            self.headers["Content-Encoding"] = encoding

    def read1(self, size):
        return self.read(size)


class BlobRangeTransportTests(unittest.TestCase):
    raw = b"abcdef"

    def fetch(self, responses, target):
        blob = ci.git_blob_sha(self.raw)
        ref = "refs/tags/project-ci-input-00000000-0000-4000-8000-000000000000"
        commit, tree = "1" * 40, "2" * 40
        payload = {"input_ref": ref, "input_commit": commit, "input_blob": blob,
                   "source_cipher_digest": ci.digest_bytes(self.raw)}
        reference = {"ref": ref, "object": {"type": "commit", "sha": commit}}
        replies = [reference, {"sha": commit, "parents": [], "tree": {"sha": tree}},
                   {"sha": tree, "truncated": False, "tree": [
                       {"path": "sources.enc", "mode": "100644", "type": "blob",
                        "sha": blob, "size": len(self.raw)}]}, reference]
        paths = []

        def metadata(path, token, **kwargs):
            self.assertNotIn("/blobs/", path, "ciphertext must not use the monolithic JSON read")
            self.assertEqual(token, "SYNTHETIC")
            paths.append(path)
            return replies.pop(0)

        with (patch.object(ci, "GIT_BLOB_RANGE_SIZE", 4, create=True),
              patch.object(ci, "api_json", side_effect=metadata),
              patch.object(ci.time, "sleep") as sleep,
              patch.object(ci.urllib.request, "build_opener") as build,
              patch.object(ci.urllib.request, "urlopen") as fallback):
            opened = build.return_value.open
            opened.side_effect = responses
            try:
                ci.fetch_operator_input(payload, "SYNTHETIC", target)
            finally:
                fallback.assert_not_called()
                self.requests = [call.args[0] for call in opened.call_args_list]
                self.sleeps = [call.args[0] for call in sleep.call_args_list]
                self.paths = paths

    def test_short_range_retries_and_resumes_without_restarting_validated_prefix(self):
        first = BlobRangeResponse(b"abcd", "bytes 0-3/6", 4)
        short = BlobRangeResponse(b"e", "bytes 4-5/6", 2)
        last = BlobRangeResponse(b"ef", "bytes 4-5/6", 2)
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sources.enc"
            self.fetch([first, short, last], target)
            self.assertEqual(target.read_bytes(), self.raw)
        self.assertEqual(self.paths[0], self.paths[-1])
        self.assertEqual(len(self.paths), 4)
        self.assertEqual([r.get_header("Range") for r in self.requests],
                         ["bytes=0-3", "bytes=4-5", "bytes=4-5"])
        self.assertEqual(len(self.sleeps), 1)
        for request in self.requests:
            self.assertEqual(request.full_url,
                             "https://api.github.com/repos/dobord/builder/git/blobs/" + ci.git_blob_sha(self.raw))
            self.assertEqual(request.get_header("Accept"), "application/vnd.github.raw+json")
            self.assertEqual(request.get_header("Accept-encoding"), "identity")
            self.assertIsNone(request.get_header("Authorization"))
        self.assertTrue(all(response.closed for response in (first, short, last)))

    def test_range_contract_failures_never_publish_or_retry(self):
        cases = [
            (b"abcd", "bytes 0-3/6", 4, {"status": 200}),
            (b"abcd", "bytes 1-4/6", 4, {}),
            (b"abcd", "bytes 0-3/7", 4, {}),
            (b"abcd", "bytes 0-3/6", 5, {}),
            (b"abcde", "bytes 0-3/6", 4, {}),
            (b"abcd", "bytes 0-3/6", 4, {"encoding": "gzip"}),
        ]
        for body, content_range, length, flags in cases:
            with self.subTest(content_range=content_range, length=length, flags=flags), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "sources.enc"
                response = BlobRangeResponse(body, content_range, length, **flags)
                with self.assertRaises(ValueError):
                    self.fetch([response], target)
                self.assertFalse(target.exists())
                self.assertEqual(len(self.requests), 1)
                self.assertEqual(self.sleeps, [])
                self.assertTrue(response.closed)

    def test_transient_http_retries_are_finite_and_redirects_are_rejected(self):
        url = "https://api.github.com/"
        for status, attempts in ((503, 4), (302, 1), (403, 1)):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "sources.enc"
                responses = [urllib.error.HTTPError(url, status, "SYNTHETIC", Message(), io.BytesIO())
                             for _ in range(attempts)]
                with self.assertRaises(ValueError):
                    self.fetch(responses, target)
                self.assertFalse(target.exists())
                self.assertEqual(len(self.sleeps), attempts - 1)
                self.assertEqual([r.get_header("Range") for r in self.requests], ["bytes=0-3"] * attempts)

    def test_retry_after_is_respected_and_cannot_exceed_transfer_budget(self):
        def rate_limited(retry_after):
            headers = Message()
            headers["Retry-After"] = retry_after
            return urllib.error.HTTPError("https://api.github.com/", 429, "SYNTHETIC", headers, io.BytesIO())

        first = BlobRangeResponse(b"abcd", "bytes 0-3/6", 4)
        last = BlobRangeResponse(b"ef", "bytes 4-5/6", 2)
        with tempfile.TemporaryDirectory() as tmp:
            self.fetch([rate_limited("3"), first, last], Path(tmp) / "sources.enc")
            self.assertEqual(self.sleeps, [3])
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sources.enc"
            with self.assertRaises(ValueError):
                self.fetch([rate_limited("999")], target)
            self.assertFalse(target.exists())
            self.assertEqual(len(self.requests), 1)
            self.assertEqual(self.sleeps, [])


if __name__ == "__main__":
    unittest.main()
