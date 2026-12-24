#!/usr/bin/env python3
"""Minimal read-only mock Elastic + Kibana server for deadair-action tests."""

from __future__ import annotations

import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse


def now_ms(offset_seconds: int = 0) -> int:
    return int((time.time() + offset_seconds) * 1000)


class MockElasticHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send_json(self, payload: object, status: int = 200) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _handle(self) -> None:
        if self.headers.get("Authorization") != "ApiKey testkey":
            self._send_json({"error": "unauthorized"}, status=401)
            return

        # Drain any request body so keep-alive connections stay clean.
        length = int(self.headers.get("Content-Length") or "0")
        if length > 0:
            self.rfile.read(length)

        path = unquote(urlparse(self.path).path)

        if path == "/":
            self._send_json({"version": {"number": "9.5.6"}})
            return

        if path == "/api/detection_engine/rules/_find":
            self._send_json(
                {
                    "page": 1,
                    "perPage": 100,
                    "total": 3,
                    "data": [
                        {
                            "id": "r1",
                            "rule_id": "endpoint-process-anomaly",
                            "name": "Endpoint process anomaly",
                            "enabled": True,
                            "severity": "critical",
                            "risk_score": 99,
                            "index": ["logs-endpoint.events.*"],
                        },
                        {
                            "id": "r2",
                            "rule_id": "winlog-suspicious-logon",
                            "name": "Winlog suspicious logon",
                            "enabled": True,
                            "severity": "high",
                            "risk_score": 73,
                            "index": ["winlogbeat-*"],
                        },
                        {
                            "id": "r3",
                            "rule_id": "legacy-netflow-rule",
                            "name": "Legacy netflow rule",
                            "enabled": True,
                            "severity": "medium",
                            "risk_score": 47,
                            "index": ["netflow-*"],
                        },
                    ],
                }
            )
            return

        if path == "/_data_stream/_stats":
            self._send_json(
                {
                    "data_streams": [
                        {
                            "data_stream": "logs-endpoint.events.process-default",
                            "store_size_bytes": 1048576,
                            "maximum_timestamp": now_ms(-300),
                        }
                    ]
                }
            )
            return

        if path == "/_cat/indices":
            self._send_json(
                [
                    {
                        "index": ".ds-logs-endpoint.events.process-default-2026.07.01-000001",
                        "docs.count": "5000",
                        "store.size": "1048576",
                    },
                    {
                        "index": "winlogbeat-2026.07",
                        "docs.count": "42",
                        "store.size": "123456",
                    },
                ]
            )
            return

        if path.startswith("/_resolve/index/"):
            expr = path[len("/_resolve/index/") :]
            if expr == "logs-endpoint.events.*":
                self._send_json(
                    {
                        "data_streams": [
                            {
                                "name": "logs-endpoint.events.process-default",
                                "backing_indices": [
                                    ".ds-logs-endpoint.events.process-default-2026.07.01-000001"
                                ],
                            }
                        ]
                    }
                )
            elif expr == "winlogbeat-*":
                self._send_json({"indices": [{"name": "winlogbeat-2026.07"}]})
            else:
                self._send_json({})
            return

        if path == "/winlogbeat-2026.07/_search":
            self._send_json(
                {
                    "timed_out": False,
                    "_shards": {"total": 1, "successful": 1, "failed": 0},
                    "aggregations": {"latest": {"value": now_ms(-26 * 3600)}},
                }
            )
            return

        if path == "/logs-endpoint.events.process-default/_search":
            self._send_json(
                {
                    "hits": {
                        "hits": [
                            {
                                "fields": {
                                    "@timestamp": [now_ms(-120)],
                                    "event.ingested": [now_ms(-90)],
                                }
                            }
                        ]
                    }
                }
            )
            return

        if path == "/logs-endpoint.events.process-default/_field_caps":
            self._send_json(
                {
                    "fields": {
                        "@timestamp": {"date": {}},
                        "event.action": {"keyword": {}},
                        "process.name": {"keyword": {}},
                    }
                }
            )
            return

        if path == "/winlogbeat-2026.07/_field_caps":
            self._send_json(
                {
                    "fields": {
                        "@timestamp": {"date": {}},
                        "event.code": {"long": {}},
                        "host.name": {"keyword": {}},
                    }
                }
            )
            return

        self._send_json({"error": f"not found: {path}"}, status=404)

    def do_GET(self) -> None:  # noqa: N802
        self._handle()

    def do_POST(self) -> None:  # noqa: N802
        self._handle()


def main() -> None:
    ready_file = sys.argv[1] if len(sys.argv) > 1 else ""
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockElasticHandler)
    url = f"http://127.0.0.1:{server.server_port}"
    if ready_file:
        with open(ready_file, "w", encoding="utf-8") as fh:
            fh.write(url + "\n")
    else:
        print(url, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
