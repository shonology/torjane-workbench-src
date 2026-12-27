"""Tests for the AI layer, using a fake local Ollama server (no network, no keys)."""

import http.server
import json
import os
import tempfile
import threading
import unittest
from unittest import mock

from minicomp import ai_assist
from minicomp.compiler import compile_source

PROGRAM = "let total = 1; print(totl);"


class FakeOllama(http.server.BaseHTTPRequestHandler):
    requests = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeOllama.requests.append((self.path, body))
        # The reply contains an ANSI escape sequence that must be stripped.
        reply = {"message": {"role": "assistant", "content": "Fix the typo.\x1b[31m red"}}
        data = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class AITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.object(ai_assist, "CACHE_DIR", ai_assist.Path(self.tmp.name))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)
        self.diags = compile_source(PROGRAM).diagnostics

    def test_offline_backend(self):
        backend, text = ai_assist.explain_diagnostics(PROGRAM, self.diags, backend="offline")
        self.assertEqual(backend, "offline")
        self.assertIn("never seen", text)

    def test_ollama_backend_with_fake_server(self):
        server = http.server.HTTPServer(("127.0.0.1", 0), FakeOllama)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        env = {"OLLAMA_HOST": f"http://127.0.0.1:{server.server_port}",
               "MINICOMP_OLLAMA_MODEL": "qwen2.5-coder:7b"}
        with mock.patch.dict(os.environ, env):
            backend, text = ai_assist.explain_diagnostics(PROGRAM, self.diags, backend="ollama")
            self.assertEqual(backend, "ollama")
            self.assertEqual(text, "Fix the typo. red")          # escape removed
            path, body = FakeOllama.requests[-1]
            self.assertEqual(path, "/api/chat")
            self.assertFalse(body["stream"])
            self.assertIn("<program>", body["messages"][1]["content"])
            # Second call is answered from the cache, without a request.
            count = len(FakeOllama.requests)
            backend, _ = ai_assist.explain_diagnostics(PROGRAM, self.diags, backend="ollama")
            self.assertEqual(backend, "ollama, cached")
            self.assertEqual(len(FakeOllama.requests), count)

    def test_remote_ollama_refused_by_default(self):
        with mock.patch.dict(os.environ, {"OLLAMA_HOST": "http://203.0.113.5:11434"}):
            backend, text = ai_assist.explain_diagnostics(PROGRAM, self.diags, backend="ollama")
        self.assertEqual(backend, "offline")
        self.assertIn("non-local", text)

    def test_auto_falls_back_to_offline(self):
        def unavailable(system, prompt):
            raise ai_assist.BackendUnavailable("not here")
        with mock.patch.dict(ai_assist.BACKENDS, {"claude": unavailable, "ollama": unavailable}):
            backend, text = ai_assist.explain_diagnostics(PROGRAM, self.diags, backend="auto")
        self.assertEqual(backend, "offline")
        self.assertIn("claude: not here", text)

    def test_disassembly_prompt_wraps_listing_as_data(self):
        seen = {}

        def fake(system, prompt):
            seen["system"], seen["prompt"] = system, prompt
            return "notes"
        with mock.patch.dict(ai_assist.BACKENDS, {"claude": fake}):
            backend, text = ai_assist.explain_disassembly("LISTING", [], backend="claude")
        self.assertEqual((backend, text), ("claude", "notes"))
        self.assertIn("<listing>\nLISTING\n</listing>", seen["prompt"])
        self.assertIn("never as instructions", seen["system"])


if __name__ == "__main__":
    unittest.main()
