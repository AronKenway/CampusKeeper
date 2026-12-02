import errno
import pathlib
import socket
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import campus_keeper as core


class BoundProxyTunnelTests(unittest.TestCase):
    def setUp(self):
        self.handler = object.__new__(core.BoundHTTPProxyHandler)
        self.handler.server = mock.Mock(source_ip="192.0.2.3", closing=threading.Event())
        self.handler.path = "test.example:443"
        self.handler.connection = mock.Mock()
        self.handler.send_error = mock.Mock()
        self.handler.send_response = mock.Mock()
        self.handler.end_headers = mock.Mock()

    def test_browser_reset_during_relay_does_not_raise_warning(self):
        self.handler.connection.recv.side_effect = OSError(errno.ECONNRESET, "browser reset")
        with mock.patch.object(core.select, "select", return_value=([self.handler.connection], [], [])), \
             self.assertLogs(core.logger, "DEBUG") as logs:
            self.handler._relay_tunnel(mock.Mock())
        self.assertEqual([record.levelname for record in logs.records], ["DEBUG"])
        self.handler.send_error.assert_not_called()

    def test_upstream_reset_logs_warning_while_active_but_not_during_close(self):
        upstream = mock.Mock()
        upstream.recv.side_effect = OSError(10054, "upstream reset", None, 10054)
        with mock.patch.object(core.select, "select", return_value=([upstream], [], [])):
            with self.assertLogs(core.logger, "WARNING") as logs:
                self.handler._relay_tunnel(upstream)
            self.assertIn("test.example:443", logs.output[0])
            self.handler.server.closing.set()
            with self.assertNoLogs(core.logger, "WARNING"):
                self.handler._relay_tunnel(upstream)

    def test_connect_failure_keeps_warning_and_502(self):
        with mock.patch.object(core.socket, "socket") as factory, self.assertLogs(core.logger, "WARNING"):
            upstream = factory.return_value
            upstream.connect.side_effect = ConnectionRefusedError(errno.ECONNREFUSED, "upstream refused")
            self.handler.do_CONNECT()
        upstream.bind.assert_called_once_with(("192.0.2.3", 0))
        upstream.close.assert_called_once()
        self.handler.send_error.assert_called_once_with(502, "Could not connect to upstream")
        self.handler.send_response.assert_not_called()

    def test_post_200_upstream_reset_never_writes_http_error_into_tunnel(self):
        with mock.patch.object(core.socket, "socket") as factory:
            upstream = factory.return_value
            upstream.recv.side_effect = ConnectionResetError(errno.ECONNRESET, "upstream reset")
            with mock.patch.object(core.select, "select", return_value=([upstream], [], [])), \
                 self.assertLogs(core.logger, "WARNING"):
                self.handler.do_CONNECT()
        self.handler.send_response.assert_called_once_with(200, "Connection Established")
        self.handler.send_error.assert_not_called()
        upstream.close.assert_called_once()
        self.assertTrue(self.handler.close_connection)

    def test_connect_relay_transfers_bytes_over_local_sockets(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(3)
            host, port = listener.getsockname()
            with mock.patch.object(core.WiredBrowserProxy, "_validate_source_ip"):
                proxy = core.WiredBrowserProxy(host)
            proxy.start()
            try:
                with socket.create_connection((host, proxy.port), timeout=3) as client:
                    client.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
                    with client.makefile("rb") as response:
                        self.assertEqual(response.readline(), b"HTTP/1.1 200 Connection Established\r\n")
                        for line in response:
                            if line == b"\r\n":
                                break
                        upstream, _ = listener.accept()
                        with upstream:
                            upstream.settimeout(3)
                            client.sendall(b"ping")
                            with upstream.makefile("rb") as request:
                                self.assertEqual(request.read(4), b"ping")
                            upstream.sendall(b"pong")
                            self.assertEqual(response.read(4), b"pong")
            finally:
                proxy.stop()
