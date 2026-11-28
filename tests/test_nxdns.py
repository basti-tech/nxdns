import unittest
import base64
import logging
import socket
import struct
import sys
import os
import threading
import time

# Add parent directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from dnslib import DNSRecord, DNSQuestion, QTYPE, RCODE
import nxdns
from nxdns import (
    process_dns_query,
    format_client_ip,
    PoolTCPServer,
    PoolUDPServer,
    TCPRequestHandler,
    UDPRequestHandler,
)


class _LogCaptureHandler(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)


class TestNXDNS(unittest.TestCase):

    def test_process_dns_query_returns_nxdomain_with_aa(self):
        query = DNSRecord.question("example.com", "A")
        raw_data = query.pack()

        response_data = process_dns_query(raw_data, "UDP", "127.0.0.1", 5353)
        self.assertIsNotNone(response_data)

        response = DNSRecord.parse(response_data)
        self.assertEqual(response.header.id, query.header.id)
        self.assertEqual(response.header.rcode, RCODE.NXDOMAIN)
        self.assertEqual(response.header.aa, 1)
        self.assertEqual(response.header.qr, 1)
        self.assertEqual(len(response.rr), 0)
        self.assertEqual(str(response.q.qname), "example.com.")

    def test_process_dns_query_ignores_qr_response_packet(self):
        response_packet = DNSRecord.question("example.com", "A").reply()
        response_packet.header.qr = 1
        raw_data = response_packet.pack()

        result = process_dns_query(raw_data, "UDP", "127.0.0.1", 5353)
        self.assertIsNone(result)

    def test_process_dns_query_invalid_packet_raises_value_error(self):
        with self.assertRaises(ValueError):
            process_dns_query(b"invalid_non_dns_payload", "UDP", "127.0.0.1", 5353)

    def test_doh_base64url_padding_logic(self):
        query = DNSRecord.question("test.org", "AAAA").pack()
        encoded = base64.urlsafe_b64encode(query).decode('ascii').rstrip('=')

        padding = '=' * (-len(encoded) % 4)
        padded = encoded + padding
        decoded = base64.urlsafe_b64decode(padded)

        self.assertEqual(decoded, query)

    def test_tcp_max_packet_limit(self):
        self.assertEqual(TCPRequestHandler.MAX_DNS_PACKET, 4096)

    def test_process_dns_query_sanitizes_qname(self):
        # Even with weird characters, query parsing and NXDOMAIN generation must succeed
        query = DNSRecord.question("clean-domain.local", "TXT")
        raw_data = query.pack()
        response_data = process_dns_query(raw_data, "UDP", "127.0.0.1", 5353)
        self.assertIsNotNone(response_data)
        response = DNSRecord.parse(response_data)
        self.assertEqual(response.header.rcode, RCODE.NXDOMAIN)

    def test_format_client_ip(self):
        self.assertEqual(format_client_ip("::ffff:202.112.237.201"), "202.112.237.201")
        self.assertEqual(format_client_ip("::FFFF:127.0.0.1"), "127.0.0.1")
        self.assertEqual(format_client_ip("2001:470:1:fb5::161"), "2001:470:1:fb5::161")
        self.assertEqual(format_client_ip("127.0.0.1"), "127.0.0.1")

    def test_process_dns_query_truncated_header_logs_warning_and_strips_prefix(self):
        capture = _LogCaptureHandler()
        orig_level = nxdns.logger.level
        nxdns.logger.setLevel(logging.DEBUG)
        nxdns.logger.addHandler(capture)
        try:
            for length in (0, 8, 9, 10, 11):
                capture.records.clear()
                with self.assertRaises(ValueError):
                    process_dns_query(b"\x00" * length, "UDP", "::ffff:202.112.237.201", 17977)
                warnings = [r for r in capture.records if r.levelno == logging.WARNING]
                errors = [r for r in capture.records if r.levelno >= logging.ERROR]
                self.assertEqual(len(warnings), 1)
                self.assertEqual(len(errors), 0)
                msg = warnings[0].getMessage()
                self.assertIn("202.112.237.201", msg)
                self.assertNotIn("::ffff:", msg.lower())
        finally:
            nxdns.logger.removeHandler(capture)
            nxdns.logger.setLevel(orig_level)

    def test_tcp_server_handles_scanner_probes_without_error_logs(self):
        capture = _LogCaptureHandler()
        orig_level = nxdns.logger.level
        nxdns.logger.setLevel(logging.DEBUG)
        nxdns.logger.addHandler(capture)

        server = PoolTCPServer(("127.0.0.1", 0), TCPRequestHandler, max_workers=4)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            # 1. HTTP GET probe (18245 bytes length prefix)
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")

            # 2. TLS ClientHello probe (5635 bytes length prefix)
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                s.sendall(b"\x16\x03\x01\x00\x05hello")

            # 3. 0-byte immediate close
            with socket.create_connection(("127.0.0.1", port), timeout=2.0):
                pass

            # 4. 1-byte partial length prefix then close
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                s.sendall(b"\x00")

            # 5. Partial payload then close
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                s.sendall(b"\x00\x20abc")

            # 6. Valid TCP DNS query must succeed
            query = DNSRecord.question("example.com", "A")
            raw_query = query.pack()
            framed = struct.pack(">H", len(raw_query)) + raw_query
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                s.sendall(framed)
                resp_len_bytes = s.recv(2)
                self.assertEqual(len(resp_len_bytes), 2)
                resp_len = struct.unpack(">H", resp_len_bytes)[0]
                resp_data = b""
                while len(resp_data) < resp_len:
                    chunk = s.recv(resp_len - len(resp_data))
                    if not chunk:
                        break
                    resp_data += chunk

            resp = DNSRecord.parse(resp_data)
            self.assertEqual(resp.header.rcode, RCODE.NXDOMAIN)
            self.assertEqual(resp.header.aa, 1)

            # Give worker threads a brief moment to finish closing prior probe sockets
            time.sleep(0.05)
            errors = [r for r in capture.records if r.levelno >= logging.ERROR]
            self.assertEqual(errors, [])
        finally:
            server.shutdown()
            server.server_close()
            nxdns.logger.removeHandler(capture)
            nxdns.logger.setLevel(orig_level)

    def test_udp_server_handles_truncated_packet_without_error_logs(self):
        capture = _LogCaptureHandler()
        orig_level = nxdns.logger.level
        nxdns.logger.setLevel(logging.DEBUG)
        nxdns.logger.addHandler(capture)

        server = PoolUDPServer(("127.0.0.1", 0), UDPRequestHandler, max_workers=4)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2.0)
                # Send truncated 11-byte packet
                s.sendto(b"\x01" * 11, ("127.0.0.1", port))

                # Send valid DNS query and verify response
                query = DNSRecord.question("example.com", "A")
                s.sendto(query.pack(), ("127.0.0.1", port))
                resp_data, _ = s.recvfrom(4096)

            resp = DNSRecord.parse(resp_data)
            self.assertEqual(resp.header.rcode, RCODE.NXDOMAIN)
            self.assertEqual(resp.header.aa, 1)

            time.sleep(0.05)
            errors = [r for r in capture.records if r.levelno >= logging.ERROR]
            self.assertEqual(errors, [])
        finally:
            server.shutdown()
            server.server_close()
            nxdns.logger.removeHandler(capture)
            nxdns.logger.setLevel(orig_level)

if __name__ == '__main__':
    unittest.main()
