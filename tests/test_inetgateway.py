# SPDX-License-Identifier: GPL-3.0-or-later
import json, os, queue, sys, random, socket, struct, tempfile, unittest
import sys as _sys
_sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import inetgateway as lg

ME, GW = b"\x02\x00\x00\x00\x00\x01", b"\x02\x00\x00\x00\x00\xfe"


def _w(path, blob):
    with open(path, "wb") as fh:
        fh.write(blob)


def eth4(ip):
    return lg.build_ethernet(GW, ME, 0x0800, ip)


class DecodeTests(unittest.TestCase):
    def test_tcp_syn_ack(self):
        pkt = eth4(lg.build_ipv4("10.0.0.2", "93.184.216.34", 6, lg.build_tcp(51000, 443, 7, 9, 0x12)))
        d = lg.decode(pkt, lg.LINK_ETHERNET, detail=True)
        self.assertEqual((d.proto, d.l4, d.src, d.dst, d.sport, d.dport), ("TCP", "tcp", "10.0.0.2", "93.184.216.34", 51000, 443))
        self.assertIn("[SYN,ACK]", d.info)
        self.assertEqual(d.ipver, 4)
        self.assertTrue(any(t == "Transmission Control Protocol" for t, _ in d.layers))

    def test_tcp_payload_length_from_ip_header_not_capture(self):
        full = lg.build_ipv4("10.0.0.2", "10.0.0.3", 6, lg.build_tcp(1, 2, 0, 0, 0x10, b"z" * 500))
        d = lg.decode(full[:60], lg.LINK_RAW)  # snaplen-truncated
        self.assertIn("Len=500", d.info)

    def test_udp_dns_query(self):
        ip = lg.build_ipv4("10.0.0.2", "10.0.0.1", 17, lg.build_udp(5000, 53, lg.build_dns_query("Example.Test", 28)))
        d = lg.decode(eth4(ip), lg.LINK_ETHERNET)
        self.assertEqual(d.proto, "DNS")
        self.assertEqual(d.l4, "udp")
        self.assertIn("AAAA", d.info)
        self.assertIn("Example.Test", d.info)

    def test_ipv6_udp(self):
        ip6 = lg.build_ipv6("fe80::1", "ff02::fb", 17, lg.build_udp(5353, 5353, lg.build_dns_query("printer.local")))
        d = lg.decode(lg.build_ethernet(GW, ME, 0x86DD, ip6), lg.LINK_ETHERNET)
        self.assertEqual((d.ipver, d.src, d.dst, d.proto), (6, "fe80::1", "ff02::fb", "MDNS"))

    def test_ipv6_extension_header_skipped(self):
        hop = bytes([17, 0]) + b"\x00" * 6  # next=UDP, len=0 -> 8 bytes
        ip6 = lg.build_ipv6("2001:db8::1", "2001:db8::2", 0, hop + lg.build_udp(1000, 2000, b"hi"))
        d = lg.decode(ip6, lg.LINK_RAW)
        self.assertEqual((d.proto, d.sport, d.dport), ("UDP", 1000, 2000))

    def test_ipv4_mapped_and_arp(self):
        arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, ME, socket.inet_aton("10.0.0.2"), b"\0" * 6, socket.inet_aton("10.0.0.1"))
        d = lg.decode(lg.build_ethernet(b"\xff" * 6, ME, 0x0806, arp), lg.LINK_ETHERNET)
        self.assertEqual(d.proto, "ARP")
        self.assertEqual(d.info, "Who has 10.0.0.1? Tell 10.0.0.2")

    def test_icmp(self):
        d = lg.decode(lg.build_ipv4("1.1.1.1", "2.2.2.2", 1, b"\x08\x00\x00\x00\x00\x01\x00\x01"), lg.LINK_RAW)
        self.assertEqual(d.proto, "ICMP")
        self.assertIn("Echo request", d.info)

    def test_fragment_not_parsed_as_l4(self):
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0x00B9, 64, 6, 0, socket.inet_aton("1.1.1.1"), socket.inet_aton("2.2.2.2"))
        d = lg.decode(hdr + b"\0" * 20, lg.LINK_RAW)
        self.assertIsNone(d.l4)
        self.assertIn("Fragmented", d.info)

    def test_offload_total_length_zero(self):
        ip = bytearray(lg.build_ipv4("1.1.1.1", "2.2.2.2", 6, lg.build_tcp(1, 2, 0, 0, 0x10, b"abc")))
        ip[2:4] = b"\0\0"
        d = lg.decode(bytes(ip), lg.LINK_RAW)
        self.assertEqual(d.proto, "TCP")
        self.assertIn("Len=3", d.info)

    def test_truncated_inputs_do_not_raise(self):
        pkt = eth4(lg.build_ipv4("10.0.0.2", "10.0.0.3", 6, lg.build_tcp(1, 2, 0, 0, 2)))
        for n in range(len(pkt) + 1):
            for lt in (0, 1, 101, 999):
                lg.decode(pkt[:n], lt, detail=True)

    def test_fuzz_random_bytes_never_raise(self):
        rnd = random.Random(7)
        for _ in range(5000):
            b = bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 120)))
            for lt in (0, 1, 101):
                lg.decode(b, lt, detail=True)

    def test_fuzz_mutated_valid_packets(self):
        rnd = random.Random(9)
        base = eth4(lg.build_ipv4("10.0.0.2", "10.0.0.1", 17, lg.build_udp(5000, 53, lg.build_dns_query("a.b.c"))))
        for _ in range(5000):
            b = bytearray(base)
            for _ in range(rnd.randrange(1, 6)):
                b[rnd.randrange(len(b))] = rnd.randrange(256)
            lg.decode(bytes(b), lg.LINK_ETHERNET, detail=True)

    def test_dns_pointer_loop_rejected(self):
        hdr = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0)
        loop = hdr + b"\xc0\x0c" + struct.pack("!HH", 1, 1)  # pointer to itself
        d = lg.decode(lg.build_ipv4("1.1.1.1", "2.2.2.2", 17, lg.build_udp(1, 53, loop)), lg.LINK_RAW)
        self.assertEqual(d.proto, "UDP")  # not DNS, summary kept

    def test_dns_compression_pointer_is_relative_to_dns_message(self):
        hdr = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0)
        qname = b"\x03www\x07example\x04test\x00"
        msg = hdr + qname + struct.pack("!HH", 1, 1) + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\x01\x02\x03\x04"
        d = lg.decode(lg.build_ipv4("1.1.1.1", "2.2.2.2", 17, lg.build_udp(53, 4000, msg)), lg.LINK_RAW)
        self.assertEqual(d.proto, "DNS")
        self.assertIn("www.example.test", d.info)
        # a pointer in the QUESTION name must resolve inside the DNS message, not the IP header
        q2 = hdr + b"\x03abc\xc0\x16" + struct.pack("!HH", 1, 1) + b"\x03xyz\x00"
        d2 = lg.decode(lg.build_ipv4("1.1.1.1", "2.2.2.2", 17, lg.build_udp(4000, 53, q2)), lg.LINK_RAW)
        self.assertIn("abc.xyz", d2.info)

    def test_untrusted_strings_sanitised(self):
        q = lg.build_dns_query("a\x1b[31mb.test")
        d = lg.decode(lg.build_ipv4("1.1.1.1", "2.2.2.2", 17, lg.build_udp(1, 53, q)), lg.LINK_RAW)
        self.assertNotIn("\x1b", d.info)

    def test_null_link_loopback(self):
        ip = lg.build_ipv4("127.0.0.1", "127.0.0.1", 6, lg.build_tcp(1, 2, 0, 0, 2))
        d = lg.decode(struct.pack("<I", 2) + ip, lg.LINK_NULL)
        self.assertEqual((d.proto, d.src), ("TCP", "127.0.0.1"))

    def test_hexdump(self):
        out = lg.hexdump(bytes(range(32, 50)))
        self.assertTrue(out.startswith("0000  20 21 22"))
        self.assertEqual(len(out.splitlines()), 2)


class FilterTests(unittest.TestCase):
    def setUp(self):
        def mk(ip):
            d = lg.decode(ip, lg.LINK_RAW)
            return lg.Packet(1.0, ip, len(ip), d, "chrome.exe (42)" if d.dport == 443 else "")
        self.tcp = mk(lg.build_ipv4("10.0.0.2", "93.184.216.34", 6, lg.build_tcp(51000, 443, 0, 0, 2)))
        self.dns = mk(lg.build_ipv4("10.0.0.2", "10.0.0.1", 17, lg.build_udp(5000, 53, lg.build_dns_query("x.test"))))
        self.v6 = mk(lg.build_ipv6("2001:db8::1", "2001:db8::2", 17, lg.build_udp(1, 2, b"")))

    def f(self, text, p):
        return lg.compile_filter(text)(p)

    def test_protocols(self):
        self.assertTrue(self.f("tcp", self.tcp))
        self.assertFalse(self.f("tcp", self.dns))
        self.assertTrue(self.f("udp", self.dns) and self.f("dns", self.dns))
        self.assertTrue(self.f("ipv6", self.v6) and not self.f("ipv6", self.tcp))

    def test_fields(self):
        self.assertTrue(self.f("ip==93.184.216.34", self.tcp))
        self.assertTrue(self.f("port==443", self.tcp) and not self.f("port==80", self.tcp))
        self.assertTrue(self.f("proc==CHROME", self.tcp))
        self.assertTrue(self.f("ip==2001:0db8:0:0:0:0:0:2", self.v6))
        self.assertTrue(self.f("len>20", self.tcp) and not self.f("len>2000", self.tcp))

    def test_and_and_negation(self):
        self.assertTrue(self.f("tcp port==443", self.tcp))
        self.assertFalse(self.f("tcp port==53", self.tcp))
        self.assertTrue(self.f("!udp", self.tcp) and not self.f("!udp", self.dns))
        self.assertTrue(self.f("x.test", self.dns))

    def test_empty_matches_all(self):
        self.assertTrue(self.f("   ", self.tcp))

    def test_invalid_filters_raise(self):
        for bad in ("ip==999.1.1.1", "port==99999", "port==abc", "foo==1", "!", "proc==", "ip=="):
            with self.assertRaises(ValueError, msg=bad):
                lg.compile_filter(bad)


class StoreAndPipelineTests(unittest.TestCase):
    def test_store_bounded_and_contiguous(self):
        s = lg.PacketStore(5)
        d = lg.Decoded()
        for _ in range(12):
            s.add(lg.Packet(1.0, b"", 0, d))
        self.assertEqual((len(s), s.total), (5, 12))
        self.assertIsNone(s.get(7))
        self.assertEqual(s.get(8).no, 8)
        self.assertEqual(s.get(12).no, 12)

    def test_queue_bound_counts_drops(self):
        q = queue.Queue(10)
        p = lg.Pipeline(lg.LINK_RAW, 128, q)
        pkt = lg.build_ipv4("1.1.1.1", "2.2.2.2", 17, lg.build_udp(1, 2, b"x"))
        for _ in range(25):
            p.feed(1.0, pkt, len(pkt))
        self.assertEqual((q.qsize(), p.dropped), (10, 15))

    def test_snaplen_truncates_storage_not_wirelen(self):
        q = queue.Queue(10)
        p = lg.Pipeline(lg.LINK_RAW, 64, q)
        pkt = lg.build_ipv4("1.1.1.1", "2.2.2.2", 17, lg.build_udp(1, 2, b"x" * 1000))
        p.feed(1.0, pkt, len(pkt))
        got = q.get_nowait()
        self.assertEqual((len(got.raw), got.wirelen), (64, len(pkt)))


class AttributionTests(unittest.TestCase):
    def mk(self):
        a = lg.Attributor(lg.ProcessNames(lambda pid: {42: r"C:\Program Files\App\app.exe"}.get(pid)))
        return a

    def test_parse_tcp4_and_attribute_both_directions(self):
        def port(p):
            return ((p & 0xFF) << 8) | (p >> 8)
        row = struct.pack("<I4sI4sII", 5, socket.inet_aton("10.0.0.2"), port(51000), socket.inet_aton("93.184.216.34"), port(443), 42)
        tcp = lg.parse_tcp_table(struct.pack("<I", 1) + row, False)
        self.assertEqual(tcp, {("10.0.0.2", 51000, "93.184.216.34", 443): 42})
        a = self.mk()
        a.update(tcp, {})
        out = lg.decode(lg.build_ipv4("10.0.0.2", "93.184.216.34", 6, lg.build_tcp(51000, 443, 0, 0, 2)), lg.LINK_RAW)
        inc = lg.decode(lg.build_ipv4("93.184.216.34", "10.0.0.2", 6, lg.build_tcp(443, 51000, 0, 0, 0x12)), lg.LINK_RAW)
        self.assertEqual(a.lookup(out)[0], "app.exe (42)")
        self.assertEqual(a.lookup(inc)[0], "app.exe (42)")

    def test_unknown_stays_blank_no_guessing(self):
        a = self.mk()
        a.update({("10.0.0.2", 51000, "93.184.216.34", 443): 42}, {})
        other = lg.decode(lg.build_ipv4("10.0.0.2", "93.184.216.34", 6, lg.build_tcp(51001, 443, 0, 0, 2)), lg.LINK_RAW)
        self.assertEqual(a.lookup(other), ("", ""))

    def test_udp_local_port_and_ambiguity(self):
        def port(p):
            return ((p & 0xFF) << 8) | (p >> 8)
        buf = struct.pack("<I", 1) + struct.pack("<4sII", b"\0\0\0\0", port(5000), 42)
        udp = lg.parse_udp_table(buf, False)
        a = self.mk()
        a.update({}, udp)
        d = lg.decode(lg.build_ipv4("10.0.0.2", "10.0.0.1", 17, lg.build_udp(5000, 9999, b"")), lg.LINK_RAW)
        label, why = a.lookup(d)
        self.assertEqual(label, "app.exe (42)")
        self.assertIn("lower confidence", why)
        a.update({}, {5000: [("0.0.0.0", 42), ("0.0.0.0", 43)]})
        self.assertEqual(a.lookup(d), ("", ""))

    def test_parse_v6_tables(self):
        la, ra = ipaddress_bytes("2001:db8::1"), ipaddress_bytes("2001:db8::2")
        row = struct.pack("<16sII16sIIII", la, 0, 0x5000, ra, 0, 0xBB01, 5, 99)
        t = lg.parse_tcp_table(struct.pack("<I", 1) + row, True)
        self.assertEqual(list(t.values()), [99])
        urow = struct.pack("<16sIII", la, 0, 0x3500, 77)
        u = lg.parse_udp_table(struct.pack("<I", 1) + urow, True)
        self.assertEqual(u[53], [("2001:db8::1", 77)])

    def test_table_parsers_tolerate_garbage(self):
        rnd = random.Random(3)
        for _ in range(500):
            b = bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 200)))
            for v6 in (False, True):
                lg.parse_tcp_table(b, v6)
                lg.parse_udp_table(b, v6)

    def test_special_pids(self):
        n = lg.ProcessNames(lambda pid: None)
        self.assertEqual(n.get(4)[0], "System")
        a = lg.Attributor(n)
        a.update({("1.1.1.1", 1, "2.2.2.2", 2): 1234}, {})
        d = lg.decode(lg.build_ipv4("1.1.1.1", "2.2.2.2", 6, lg.build_tcp(1, 2, 0, 0, 2)), lg.LINK_RAW)
        self.assertEqual(a.lookup(d)[0], "PID 1234")


def ipaddress_bytes(s):
    import ipaddress
    return ipaddress.IPv6Address(s).packed


class FileTests(unittest.TestCase):
    def test_csv_injection_escaped_and_rows(self):
        d = lg.Decoded()
        d.src, d.dst, d.proto, d.info = "=cmd|calc", "@x", "TCP", "-1+1"
        p = lg.Packet(10.5, b"", 60, d, "+proc")
        p.no = 1
        with tempfile.TemporaryDirectory() as t:
            path = os.path.join(t, "o.csv")
            lg.export_csv(path, [p], 10.0)
            with open(path, encoding="utf-8-sig") as fh:
                rows = fh.read().splitlines()
        self.assertEqual(len(rows), 2)
        self.assertIn("'=cmd|calc", rows[1])
        self.assertIn("'@x", rows[1])
        self.assertIn("'+proc", rows[1])
        self.assertIn("'-1+1", rows[1])
        self.assertIn("0.500000", rows[1])

    def test_pcap_round_trip(self):
        pkts = []
        for i in range(3):
            raw = lg.build_ipv4("1.1.1.1", "2.2.2.2", 17, lg.build_udp(i, 2, b"p" * (i + 1)))
            p = lg.Packet(1700000000.25 + i, raw, len(raw) + 5, lg.decode(raw, lg.LINK_RAW))
            pkts.append(p)
        with tempfile.TemporaryDirectory() as t:
            path = os.path.join(t, "o.pcap")
            lg.write_pcap(path, pkts, lg.LINK_RAW, 65535)
            lt, snap, got = lg.read_pcap(path)
            self.assertFalse(os.path.exists(path + ".tmp"))
        self.assertEqual((lt, snap, len(got)), (lg.LINK_RAW, 65535, 3))
        for p, (ts, data, wl) in zip(pkts, got):
            self.assertEqual((data, wl), (p.raw, p.wirelen))
            self.assertAlmostEqual(ts, p.ts, places=5)

    def test_pcap_rejects_bad_files(self):
        with tempfile.TemporaryDirectory() as t:
            path = os.path.join(t, "bad.pcap")
            for blob in (b"", b"x" * 10, b"\x0a\x0d\x0d\x0a" + b"\0" * 40):  # last one is pcapng magic
                _w(path, blob)
                with self.assertRaises(ValueError):
                    lg.read_pcap(path)
            hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            _w(path, hdr + struct.pack("<IIII", 0, 0, 10**9, 10**9))
            with self.assertRaises(ValueError):
                lg.read_pcap(path)
            _w(path, hdr + struct.pack("<IIII", 0, 0, 100, 100) + b"short")
            self.assertEqual(lg.read_pcap(path)[2], [])  # truncated final record is dropped, no crash


class ConfigTests(unittest.TestCase):
    def test_defaults_when_missing(self):
        with tempfile.TemporaryDirectory() as t:
            cfg, warn = lg.load_config(os.path.join(t, "c.json"))
        self.assertEqual(cfg, lg.DEFAULT_CONFIG)
        self.assertIsNone(warn)

    def test_round_trip_and_theme_persist(self):
        with tempfile.TemporaryDirectory() as t:
            path = os.path.join(t, "sub", "c.json")
            cfg = dict(lg.DEFAULT_CONFIG, theme="dark", snaplen=256)
            self.assertTrue(lg.save_config(cfg, path))
            got, warn = lg.load_config(path)
            self.assertEqual((got["theme"], got["snaplen"], warn), ("dark", 256, None))
            self.assertEqual([f for f in os.listdir(os.path.dirname(path)) if f.endswith(".tmp")], [])


    def test_config_dir_override_for_tests(self):
        with tempfile.TemporaryDirectory() as d:
            old = os.environ.get("INETGATEWAY_CONFIG_DIR")
            os.environ["INETGATEWAY_CONFIG_DIR"] = d
            try:
                self.assertEqual(lg.config_dir(), d)
                self.assertTrue(lg.KeyStore().path.startswith(d))
                self.assertTrue(lg.IntelCache().path.startswith(d))
            finally:
                if old is None:
                    os.environ.pop("INETGATEWAY_CONFIG_DIR", None)
                else:
                    os.environ["INETGATEWAY_CONFIG_DIR"] = old
        self.assertIn("InetGateway", lg.config_dir())

    def test_corrupt_file_set_aside(self):
        with tempfile.TemporaryDirectory() as t:
            path = os.path.join(t, "c.json")
            _w(path, b"{not json")
            cfg, warn = lg.load_config(path)
            self.assertEqual(cfg, lg.DEFAULT_CONFIG)
            self.assertIn("config.json.bad", warn)
            self.assertTrue(os.path.exists(path + ".bad"))

    def test_validation_rejects_bad_values(self):
        cfg = lg.validate_config({"theme": "neon", "snaplen": 5, "max_packets": "lots", "promiscuous": "yes",
                                  "interface": "x" * 999, "extra": 1})
        self.assertEqual(cfg, lg.DEFAULT_CONFIG)
        self.assertEqual(lg.validate_config([1, 2]), lg.DEFAULT_CONFIG)
        self.assertEqual(lg.validate_config({"snaplen": True})["snaplen"], lg.DEFAULT_CONFIG["snaplen"])


L = "10.0.0.2"


def mkpkt(src, dst, proto, payload, proc="", ts=1000.0, wire=None):
    ip = lg.build_ipv4(src, dst, proto, payload) if ":" not in src else lg.build_ipv6(src, dst, proto, payload)
    d = lg.decode(ip, lg.LINK_RAW)
    return lg.Packet(ts, ip, wire or len(ip), d, proc)


class DashboardStatsTests(unittest.TestCase):
    def setUp(self):
        self.st = lg.Stats({L, "fe80::2"})

    def test_app_name_grouping(self):
        self.assertEqual(lg.app_name("chrome.exe (123)"), "chrome.exe")
        self.assertEqual(lg.app_name("svchost.exe [Dnscache, NlaSvc] (9)"), "svchost.exe [Dnscache, NlaSvc]")
        self.assertEqual(lg.app_name("PID 77"), "PID 77")
        self.assertEqual(lg.app_name(""), lg.UNATTRIBUTED)

    def test_direction_counts_and_bytes(self):
        out = mkpkt(L, "93.184.216.34", 6, lg.build_tcp(50000, 443, 1, 1, 0x10, b"a" * 100), "a.exe (1)", wire=200)
        inn = mkpkt("93.184.216.34", L, 6, lg.build_tcp(443, 50000, 1, 1, 0x10, b"b" * 300), "a.exe (1)", wire=400)
        for p in (out, inn):
            self.st.add(p)
        a = self.st.apps["a.exe"]
        self.assertEqual((a.sent_pkts, a.sent_bytes, a.recv_pkts, a.recv_bytes), (1, 200, 1, 400))
        self.assertEqual((self.st.sent_bytes, self.st.recv_bytes, self.st.other_pkts), (200, 400, 0))

    def test_flow_merges_both_directions_and_ephemeral_ports(self):
        for lp in (50000, 50001):
            self.st.add(mkpkt(L, "1.2.3.4", 6, lg.build_tcp(lp, 443, 1, 1, 0x10), "a.exe (1)", wire=100))
            self.st.add(mkpkt("1.2.3.4", L, 6, lg.build_tcp(443, lp, 1, 1, 0x10), "a.exe (1)", wire=300))
        self.assertEqual(len(self.st.flows), 1)
        f = next(iter(self.st.flows.values()))
        self.assertEqual((f.from_ip, f.to_ip, f.rport, f.fwd_pkts, f.fwd_bytes, f.rev_pkts, f.rev_bytes),
                         (L, "1.2.3.4", 443, 2, 200, 2, 600))

    def test_connection_opened_counts_only_outbound_syn(self):
        self.st.add(mkpkt(L, "1.2.3.4", 6, lg.build_tcp(50000, 443, 1, 0, 0x02), "a.exe (1)"))
        self.st.add(mkpkt("1.2.3.4", L, 6, lg.build_tcp(443, 50000, 1, 2, 0x12), "a.exe (1)"))  # SYN-ACK
        self.st.add(mkpkt("1.2.3.4", L, 6, lg.build_tcp(443, 51000, 1, 0, 0x02), "a.exe (1)"))  # inbound SYN
        self.assertEqual(self.st.apps["a.exe"].conns, 1)

    def test_unknown_local_addresses_never_guess_direction(self):
        st = lg.Stats(())
        st.add(mkpkt(L, "1.2.3.4", 17, lg.build_udp(1, 2, b"x")))
        self.assertEqual((st.sent_pkts, st.recv_pkts, st.other_pkts), (0, 0, 1))
        st2 = lg.Stats({L})
        st2.add(mkpkt("8.8.8.8", "9.9.9.9", 17, lg.build_udp(1, 2, b"x")))  # neither side is this PC
        self.assertEqual(st2.other_pkts, 1)

    def test_incoming_broadcast_and_multicast_count_as_received(self):
        self.st.add(mkpkt("10.0.0.9", "10.0.0.255", 17, lg.build_udp(137, 137, b"x")))
        self.st.add(mkpkt("10.0.0.9", "224.0.0.251", 17, lg.build_udp(5353, 5353, b"x")))
        self.assertEqual(self.st.recv_pkts, 2)

    def test_ipv6_direction(self):
        self.st.add(mkpkt("fe80::2", "ff02::fb", 17, lg.build_udp(5353, 5353, b"x")))
        self.assertEqual(self.st.sent_pkts, 1)

    def test_dns_query_response_counts_and_answers_learned(self):
        q = mkpkt(L, "10.0.0.1", 17, lg.build_udp(5000, 53, lg.build_dns_query("example.test")), "svchost.exe [Dnscache] (5)")
        r = mkpkt("10.0.0.1", L, 17, lg.build_udp(53, 5000, lg.build_dns_response("example.test", "93.184.216.34")),
                  "svchost.exe [Dnscache] (5)")
        self.assertEqual(r.answers, [("example.test", "93.184.216.34")])
        self.assertIn("-> 93.184.216.34", r.info)
        for p in (q, r):
            self.st.add(p)
        a = self.st.apps["svchost.exe [Dnscache]"]
        self.assertEqual((a.dns_q, a.dns_r), (1, 1))
        self.assertEqual(lg.endpoint_label("93.184.216.34", self.st.local, {"93.184.216.34": "example.test"}),
                         "example.test (93.184.216.34)")
        self.assertEqual(lg.endpoint_label(L, self.st.local, {}), "This PC (10.0.0.2)")
        self.assertEqual(lg.endpoint_label("1.1.1.1", self.st.local, {}), "1.1.1.1")

    def test_dns_answer_parsing_survives_truncation_and_garbage(self):
        full = lg.build_dns_response("example.test", "1.2.3.4")
        for n in range(len(full) + 1):
            d = lg.decode(lg.build_ipv4("1.1.1.1", "2.2.2.2", 17, lg.build_udp(53, 4000, full[:n])), lg.LINK_RAW, detail=True)
            self.assertIsInstance(d.dns_answers, list)
        rnd = random.Random(5)
        for _ in range(3000):
            b = bytearray(full)
            for _ in range(rnd.randrange(1, 5)):
                b[rnd.randrange(len(b))] = rnd.randrange(256)
            lg.decode(lg.build_ipv4("1.1.1.1", "2.2.2.2", 17, lg.build_udp(53, 4000, bytes(b))), lg.LINK_RAW, detail=True)

    def test_error_responses_do_not_teach_names(self):
        msg = bytearray(lg.build_dns_response("example.test", "1.2.3.4"))
        msg[3] = (msg[3] & 0xF0) | 3  # rcode NXDOMAIN
        d = lg.decode(lg.build_ipv4("1.1.1.1", "2.2.2.2", 17, lg.build_udp(53, 4000, bytes(msg))), lg.LINK_RAW)
        self.assertEqual(d.dns_answers, [])

    def test_series_window_and_bounded_growth(self):
        self.st.add(mkpkt(L, "1.2.3.4", 17, lg.build_udp(1, 2, b""), ts=1000.2, wire=100))
        self.st.add(mkpkt("1.2.3.4", L, 17, lg.build_udp(2, 1, b""), ts=1002.7, wire=50))
        sent, recv = self.st.series_window(1002, 4)
        self.assertEqual((sent, recv), ([0, 100, 0, 0], [0, 0, 0, 50]))
        for i in range(3000):
            self.st.add(mkpkt(L, "1.2.3.4", 17, lg.build_udp(1, 2, b""), ts=2000.0 + i))
        self.assertLess(len(self.st.series), lg.SERIES_KEEP * 2 + 5)

    def test_flow_and_app_tables_are_bounded(self):
        st = lg.Stats({L})
        for i in range(lg.MAX_FLOWS + 300):
            ip = "10.%d.%d.%d" % ((i >> 16) & 255, (i >> 8) & 255, i & 255)
            st.add(mkpkt(L, ip, 17, lg.build_udp(1, 2, b""), ts=1000.0 + i))
        self.assertLessEqual(len(st.flows), lg.MAX_FLOWS)
        for i in range(lg.MAX_APPS + 100):
            st.add(mkpkt(L, "1.2.3.4", 17, lg.build_udp(1, 2, b""), "app%d.exe (1)" % i, ts=5000.0 + i))
        self.assertLessEqual(len(st.apps), lg.MAX_APPS)

    def test_sorting_and_reset(self):
        self.st.add(mkpkt(L, "1.1.1.1", 17, lg.build_udp(1, 2, b""), "small.exe (1)", wire=10))
        self.st.add(mkpkt(L, "1.1.1.1", 17, lg.build_udp(1, 2, b""), "big.exe (2)", wire=9000))
        self.assertEqual([a.name for a in self.st.apps_sorted()], ["big.exe", "small.exe"])
        self.assertEqual(len(self.st.flows_sorted("big.exe")), 1)
        self.st.reset()
        self.assertEqual((len(self.st.apps), len(self.st.flows), self.st.sent_bytes), (0, 0, 0))

    def test_helpers(self):
        self.assertEqual(lg.fmt_bytes(0), "0 B")
        self.assertEqual(lg.fmt_bytes(1536), "1.5 KB")
        self.assertEqual(lg.fmt_rate(2 * 1024 * 1024), "2.0 MB/s")
        self.assertEqual([lg.nice_ceiling(v) for v in (0, 0.5, 1, 3, 7, 120, 5001)], [1, 0.5, 1, 5, 10, 200, 10000])
        self.assertEqual(lg.top_n_slices([("a", 5), ("b", 3), ("c", 2), ("d", 1), ("z", 0)], 2),
                         [("a", 5), ("b", 3), ("Other", 3)])
        self.assertEqual(lg.top_n_slices([], 3), [])

    def test_tasklist_service_parsing(self):
        out = ('"svchost.exe","1234","Dnscache,NlaSvc"\r\n"notepad.exe","55","N/A"\r\n'
               '"spoolsv.exe","900","Spooler"\r\nbroken line\r\n"x","abc","y"\r\n')
        m = lg.parse_tasklist_svc(out)
        self.assertEqual(m, {1234: "Dnscache, NlaSvc", 900: "Spooler"})
        long = '"svchost.exe","7","%s"' % ",".join("Service%d" % i for i in range(40))
        self.assertLessEqual(len(lg.parse_tasklist_svc(long)[7]), 60)

    def test_attributor_service_label_and_local_addrs(self):
        n = lg.ProcessNames(lambda pid: r"C:\Windows\System32\svchost.exe")
        n.services = {7: "Dnscache"}
        a = lg.Attributor(n)
        a.update({(L, 50000, "1.2.3.4", 443): 7}, {5353: [("0.0.0.0", 7), ("fe80::2", 7)]})
        self.assertEqual(a.local_addrs, {L, "fe80::2"})
        d = lg.decode(lg.build_ipv4(L, "1.2.3.4", 6, lg.build_tcp(50000, 443, 0, 0, 2)), lg.LINK_RAW)
        label = a.lookup(d)[0]
        self.assertEqual(label, "svchost.exe [Dnscache] (7)")
        self.assertEqual(lg.app_name(label), "svchost.exe [Dnscache]")

    def test_demo_traffic_produces_named_software(self):
        import threading
        q = queue.Queue(5000)
        pipe = lg.Pipeline(lg.LINK_ETHERNET, 128, q, lg.make_demo_attributor())
        stop = threading.Event()
        be = lg.DemoBackend()
        th = threading.Thread(target=be.run, args=(pipe.feed, stop))
        th.start()
        import time
        time.sleep(1.5)
        stop.set()
        th.join(3)
        st = lg.Stats({lg.DemoBackend.LOCAL})
        while not q.empty():
            st.add(q.get())
        names = set(st.apps)
        self.assertIn("browser.exe", names)
        self.assertGreater(st.sent_pkts, 0)
        self.assertGreater(st.recv_pkts, 0)


class FakeClock:
    def __init__(self):
        self.t = 1_700_000_000.0
        self.waits = []

    def __call__(self):
        return self.t

    def wait(self, secs):
        self.waits.append(secs)
        self.t += secs
        return False


def forbid_real_network(*a, **k):
    raise AssertionError("the real network must not be used in tests")


def vt_doc(mal=0, sus=0, har=50, und=10, **attrs):
    a = {"last_analysis_stats": {"malicious": mal, "suspicious": sus, "harmless": har, "undetected": und}}
    a.update(attrs)
    return json.dumps({"data": {"attributes": a}}).encode()


def abuse_doc(score, reports=3, **extra):
    d = {"abuseConfidenceScore": score, "totalReports": reports, "countryCode": "US", "isp": "ACME ISP"}
    d.update(extra)
    return json.dumps({"data": d}).encode()


BUILTINS = lg.builtin_providers()
VT, ABUSE, GREY = BUILTINS["virustotal"], BUILTINS["abuseipdb"], BUILTINS["greynoise"]


def custom_spec(**over):
    spec = {"id": "my-tip", "name": "My TIP", "types": ["ip", "domain"], "url": "https://ti.example.org/api?x={value}",
            "headers": {"Authorization": "Bearer {key}"}, "key_required": True,
            "parse": {"mode": "score", "score": "risk.score", "high_min": 80, "low_min": 40, "review_min": 1}}
    spec.update(over)
    return spec


class ProviderDefinitionTests(unittest.TestCase):
    def test_builtins_are_valid_https_only_and_listed(self):
        self.assertEqual(sorted(BUILTINS), ["abuseipdb", "greynoise", "virustotal"])
        for p in BUILTINS.values():
            self.assertTrue(p.builtin)
            self.assertTrue(all(u.startswith("https://") for u in p.urls.values()), p.id)
            self.assertTrue(p.hosts and p.types)
        self.assertEqual(VT.types, ["ip", "domain", "file"])
        self.assertEqual(ABUSE.types, ["ip"])
        self.assertFalse(GREY.key_required)
        self.assertEqual(VT.hosts, ["www.virustotal.com"])

    def test_every_builtin_round_trips_through_its_own_definition(self):
        for p in BUILTINS.values():
            spec = p.to_spec()
            spec["id"] = p.id + "-copy"          # a copy must be accepted as a custom provider
            q = lg.validate_provider(json.loads(json.dumps(spec)))
            self.assertEqual((q.types, q.hosts, q.parse, q.rpm, q.daily), (p.types, p.hosts, p.parse, p.rpm, p.daily))

    def test_template_and_valid_examples_are_accepted(self):
        self.assertEqual(lg.validate_provider(json.loads(lg.PROVIDER_TEMPLATE)).id, "my-tip")
        otx = {"id": "otx", "name": "AlienVault OTX (IPv4)", "types": ["ip"],
               "url": "https://otx.alienvault.com/api/v1/indicators/IPv4/{value}/general",
               "headers": {"X-OTX-API-KEY": "{key}"}, "parse": {"mode": "score", "score": "pulse_info.count", "high_min": 10, "low_min": 3, "review_min": 1}}
        self.assertEqual(lg.validate_provider(otx).hosts, ["otx.alienvault.com"])
        misp = {"id": "misp", "name": "My MISP", "types": ["ip", "domain"], "method": "POST",
                "url": "https://misp.internal.example:8443/attributes/restSearch",
                "body": '{"returnFormat": "json", "value": "{value}"}', "ca_file": "/etc/ssl/my-ca.pem",
                "headers": {"Authorization": "{key}", "Accept": "application/json"},
                "parse": {"mode": "score", "count_of": "response.Attribute", "high_min": 3, "low_min": 1}}
        self.assertEqual(lg.validate_provider(misp).method, "POST")       # the value goes in the body, not the URL
        qkey = custom_spec(url="https://api.example.org/check?ip={value}&apikey={key}", headers={})
        self.assertEqual(lg.validate_provider(qkey).id, "my-tip")

    def test_rejections(self):
        bad = [
            ("not a dict", [1, 2]),
            ("bad id", custom_spec(id="Bad Id!")),
            ("short id", custom_spec(id="a")),
            ("reserved id", custom_spec(id="virustotal")),
            ("plain http", custom_spec(url="http://ti.example.org/x?v={value}")),
            ("ftp", custom_spec(url="ftp://ti.example.org/{value}")),
            ("no scheme", custom_spec(url="ti.example.org/{value}")),
            ("host placeholder", custom_spec(url="https://{value}.example.org/x")),
            ("userinfo", custom_spec(url="https://user:pw@ti.example.org/{value}")),
            ("no value placeholder", custom_spec(url="https://ti.example.org/static")),
            ("unknown placeholder", custom_spec(url="https://ti.example.org/{value}/{secret}")),
            ("key in path", custom_spec(url="https://ti.example.org/{key}/{value}", headers={})),
            ("space in url", custom_spec(url="https://ti.example.org/a b/{value}")),
            ("bad port", custom_spec(url="https://ti.example.org:99999/{value}")),
            ("newline in url", custom_spec(url="https://ti.example.org/{value}\nHost: evil")),
            ("header injection value", custom_spec(headers={"X-A": "ok\r\nX-Evil: 1"})),
            ("header injection name", custom_spec(headers={"X-A\r\nEvil": "v"})),
            ("forbidden header", custom_spec(headers={"Host": "evil.example", "A": "{key}"})),
            ("header placeholder", custom_spec(headers={"A": "{value}"})),
            ("key required but unused", custom_spec(headers={"Accept": "x"})),
            ("bad method", custom_spec(method="DELETE")),
            ("post without body", custom_spec(method="POST")),
            ("get with body", custom_spec(body='{"v": "{value}"}')),
            ("body not json", custom_spec(method="POST", body="not json {value}")),
            ("key in body", custom_spec(method="POST", body='{"k": "{key}", "v": "{value}"}')),
            ("rpm too high", custom_spec(rate={"rpm": 1000})),
            ("daily zero", custom_spec(rate={"daily": 0})),
            ("ttl too long", custom_spec(ttl_hours=99999)),
            ("bad types", custom_spec(types=["ip", "mac"])),
            ("empty types", custom_spec(types=[])),
            ("no parse", custom_spec(parse=None)),
            ("bad mode", custom_spec(parse={"mode": "eval", "score": "a"})),
            ("code-like path", custom_spec(parse={"mode": "score", "score": "__import__('os').system('x')", "high_min": 1})),
            ("both score and count", custom_spec(parse={"mode": "score", "score": "a", "count_of": "b", "high_min": 1})),
            ("threshold order", custom_spec(parse={"mode": "score", "score": "a", "high_min": 10, "low_min": 50})),
            ("class map bad severity", custom_spec(parse={"mode": "classification", "value": "v", "map": {"x": "Catastrophic"}})),
            ("class map empty", custom_spec(parse={"mode": "classification", "value": "v", "map": {}})),
            ("detail bad token", custom_spec(parse={"mode": "score", "score": "a", "high_min": 1, "detail": "${a b}"})),
            ("too many extras", custom_spec(parse={"mode": "score", "score": "a", "high_min": 1, "extras": {str(i): "a" for i in range(9)}})),
            ("name too long", custom_spec(name="x" * 80)),
            ("huge", custom_spec(description="x" * 30000)),
            ("not_found out of range", custom_spec(not_found=[200])),
            ("ref with key", custom_spec(ref_url="https://ti.example.org/r?k={key}&v={value}")),
        ]
        for label, spec in bad:
            with self.assertRaises(ValueError, msg=label):
                lg.validate_provider(spec)

    def test_every_error_message_is_user_readable(self):
        with self.assertRaises(ValueError) as cm:
            lg.validate_provider(custom_spec(url="http://ti.example.org/{value}"))
        self.assertIn("https://", str(cm.exception))
        with self.assertRaises(ValueError) as cm:
            lg.validate_provider(custom_spec(headers={"Accept": "x"}))
        self.assertIn("{key}", str(cm.exception))

    def test_custom_provider_files(self):
        with tempfile.TemporaryDirectory() as d:
            lg.save_custom_provider(custom_spec(), d)
            lg.save_custom_provider(custom_spec(id="second", name="Second"), d)
            _w(os.path.join(d, "broken.json"), b"{not json")
            _w(os.path.join(d, "evil.json"), json.dumps(custom_spec(id="evil", url="http://x.example/{value}")).encode())
            _w(os.path.join(d, "reserved.json"), json.dumps(custom_spec(id="virustotal")).encode())
            _w(os.path.join(d, "readme.txt"), b"ignored")
            found, problems = lg.load_custom_providers(d)
            self.assertEqual(sorted(found), ["my-tip", "second"])
            self.assertEqual(len(problems), 3)
            self.assertTrue(all(":" in x for x in problems))
            self.assertEqual([f for f in os.listdir(d) if f.endswith(".tmp")], [])
            lg.delete_custom_provider("second", d)
            lg.delete_custom_provider("second", d)                       # twice is fine
            lg.delete_custom_provider("../../etc/passwd", d)             # ids are validated, never used as paths
            self.assertEqual(sorted(lg.load_custom_providers(d)[0]), ["my-tip"])
            self.assertEqual(lg.load_custom_providers(os.path.join(d, "missing"))[0], {})
            with self.assertRaises(ValueError):
                lg.save_custom_provider(custom_spec(id="../evil"), d)


class ProviderRequestTests(unittest.TestCase):
    def test_get_request_encodes_value_and_places_key(self):
        r = lg.build_request(VT, "ip", "8.8.8.8", "K" * 64)
        self.assertEqual(r["url"], "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8")
        self.assertEqual(r["headers"]["x-apikey"], "K" * 64)
        self.assertEqual((r["method"], r["body"], r["prefix"]), ("GET", None, "https://www.virustotal.com/"))
        r = lg.build_request(ABUSE, "ip", "2001:db8::1", "K" * 20)
        self.assertIn("ipAddress=2001%3Adb8%3A%3A1&", r["url"])
        r = lg.build_request(VT, "domain", "a/b?c", "K" * 20)
        self.assertNotIn("a/b", r["url"])                                    # separators are percent-encoded

    def test_optional_key_header_is_omitted_when_no_key(self):
        self.assertNotIn("key", lg.build_request(GREY, "ip", "8.8.8.8", None)["headers"])
        self.assertEqual(lg.build_request(GREY, "ip", "8.8.8.8", "K" * 20)["headers"]["key"], "K" * 20)

    def test_key_in_query_is_percent_encoded(self):
        p = lg.validate_provider(custom_spec(url="https://api.example.org/c?ip={value}&apikey={key}", headers={}))
        r = lg.build_request(p, "ip", "8.8.8.8", "a+b/c=")
        self.assertIn("apikey=a%2Bb%2Fc%3D", r["url"])

    def test_post_body_is_valid_json_even_for_awkward_values(self):
        p = lg.validate_provider({"id": "post-tip", "name": "Post", "types": ["domain"], "method": "POST",
                                  "url": "https://ti.example.org/search", "key_required": False,
                                  "body": '{"q": "{value}", "n": 1}', "parse": {"mode": "score", "count_of": "hits", "high_min": 1}})
        for v in ("example.com", 'we"ird.com', "back\\slash.com"):
            r = lg.build_request(p, "domain", v, None)
            self.assertEqual(json.loads(r["body"])["q"], v)
            self.assertEqual(r["method"], "POST")

    def test_reference_links(self):
        self.assertEqual(lg.provider_ref(VT, "file", "a" * 64), "https://www.virustotal.com/gui/file/" + "a" * 64)
        self.assertEqual(lg.provider_ref(ABUSE, "ip", "8.8.8.8"), "https://www.abuseipdb.com/check/8.8.8.8")
        self.assertEqual(lg.provider_ref(lg.validate_provider(custom_spec()), "ip", "8.8.8.8"), "")


class ProviderParsingTests(unittest.TestCase):
    def parse(self, p, kind, status, body, value="8.8.8.8"):
        return lg.parse_provider_response(p, kind, value, status, body, 100.0)

    def test_json_get_and_templates(self):
        doc = {"a": {"b": [{"c": 5}, {"c": "x"}]}, "t": True}
        self.assertEqual(lg.json_get(doc, "a.b[0].c"), 5)
        self.assertEqual(lg.json_get(doc, "a.b[1].c"), "x")
        for miss in ("a.z", "a.b[9].c", "a.b.c", "q", "a.b[x]"):
            self.assertIsNone(lg.json_get(doc, miss), miss)
        self.assertEqual(lg.render_template("c=${a.b[0].c} t=${t} none=${nope} s=${a.b[1].c}", doc), "c=5 t=yes none= s=x")
        self.assertEqual(lg.render_template("${a}", doc), "")                  # objects are never dumped into text

    def test_virustotal_shape(self):
        r = self.parse(VT, "ip", 200, vt_doc(3, 1, 60, 20, reputation=-5, as_owner="ACME-AS", country="US"))
        self.assertEqual((r["status"], r["sev"], r["mal"], r["sus"], r["owner"], r["country"], r["provider"]),
                         ("ok", "High", 3, 1, "ACME-AS", "US", "virustotal"))
        self.assertEqual(r["extras"], {"reputation": "-5"})
        self.assertEqual(r["detail"], "3 malicious, 1 suspicious of 84 engines")
        self.assertEqual(r["ref"], "https://www.virustotal.com/gui/ip-address/8.8.8.8")
        sev = lambda m, s: self.parse(VT, "ip", 200, vt_doc(m, s))["sev"]
        self.assertEqual([sev(0, 0), sev(0, 2), sev(1, 0), sev(2, 5), sev(3, 0), sev(40, 0)],
                         ["None", "Review", "Low", "Low", "High", "High"])
        f = self.parse(VT, "file", 200, vt_doc(meaningful_name="tool.exe"), "a" * 64)
        self.assertEqual(f["owner"], "tool.exe")                               # owner falls back through the path list

    def test_abuseipdb_thresholds(self):
        got = {s: self.parse(ABUSE, "ip", 200, abuse_doc(s))["sev"] for s in (0, 1, 24, 25, 74, 75, 100)}
        self.assertEqual(got, {0: "None", 1: "Review", 24: "Review", 25: "Low", 74: "Low", 75: "High", 100: "High"})
        r = self.parse(ABUSE, "ip", 200, abuse_doc(92, 41, usageType="Data Center"))
        self.assertEqual((r["score"], r["owner"], r["country"], r["detail"]), (92.0, "ACME ISP", "US", "abuse confidence 92%, 41 reports in 90 days"))
        self.assertEqual(r["extras"], {"usage type": "Data Center"})

    def test_greynoise_classification_and_not_observed(self):
        def doc(c):
            return json.dumps({"ip": "1.2.3.4", "noise": True, "riot": False, "classification": c, "name": "scanner"}).encode()
        got = {c: self.parse(GREY, "ip", 200, doc(c))["sev"] for c in ("malicious", "benign", "unknown", "MALICIOUS", "weird")}
        self.assertEqual(got, {"malicious": "High", "benign": "None", "unknown": "Review", "MALICIOUS": "High", "weird": "Unknown"})
        self.assertEqual(self.parse(GREY, "ip", 404, b"")["status"], "notfound")
        self.assertEqual(self.parse(GREY, "ip", 200, doc("benign"))["detail"], "benign; noise yes; RIOT no")

    def test_count_of_mode_for_list_results(self):
        p = lg.validate_provider({"id": "lst", "name": "List", "types": ["ip"], "key_required": False, "url": "https://x.example.org/{value}",
                                  "parse": {"mode": "score", "count_of": "response.Attribute", "high_min": 3, "low_min": 1}})
        self.assertEqual(self.parse(p, "ip", 200, json.dumps({"response": {"Attribute": []}}).encode())["sev"], "None")
        self.assertEqual(self.parse(p, "ip", 200, json.dumps({"response": {"Attribute": [1, 2]}}).encode())["sev"], "Low")
        self.assertEqual(self.parse(p, "ip", 200, json.dumps({"response": {"Attribute": [1, 2, 3]}}).encode())["sev"], "High")
        self.assertEqual(self.parse(p, "ip", 200, b'{"response": {}}')["status"], "error")

    def test_error_statuses_and_custom_not_found(self):
        p = lg.validate_provider(custom_spec(not_found=[404, 410]))
        for code, want in ((404, "notfound"), (410, "notfound"), (401, "badkey"), (403, "badkey"), (429, "ratelimited"),
                           (500, "error"), (0, "error"), (302, "error")):
            self.assertEqual(self.parse(p, "ip", code, b"boom")["status"], want, code)
        self.assertEqual(self.parse(VT, "ip", 410, b"")["status"], "error")     # only configured codes mean "no data"

    def test_hostile_or_odd_answers_never_raise(self):
        for body in (b"not json", b"[]", b"{}", b"null", b"123", b'"str"', b'{"data":{}}', b'{"data":{"attributes":[]}}',
                     b'{"data":{"attributes":{"last_analysis_stats":[1,2]}}}', b"\xff\xfe\x00", b"{" * 50000):
            for p, kind in ((VT, "ip"), (ABUSE, "ip"), (GREY, "ip")):
                r = self.parse(p, kind, 200, body)
                self.assertIn(r["status"], ("ok", "error"), body[:20])
        r = self.parse(VT, "ip", 200, vt_doc(10 ** 9, -4, True, "x"))
        self.assertEqual((r["mal"], r["sus"], r["har"], r["und"]), (0, 0, 0, 0))
        r = self.parse(VT, "ip", 200, vt_doc(as_owner="\x1b[31mevil\nowner"))
        self.assertNotIn("\x1b", r["owner"])
        self.assertNotIn("\n", r["owner"])
        r = self.parse(ABUSE, "ip", 200, json.dumps({"data": {"abuseConfidenceScore": "NaN-ish"}}).encode())
        self.assertEqual(r["status"], "error")
        r = self.parse(ABUSE, "ip", 200, json.dumps({"data": {"abuseConfidenceScore": True}}).encode())
        self.assertEqual(r["status"], "error")                                  # booleans are not scores

    def test_verdict_text(self):
        self.assertIn("malicious", lg.verdict_text(self.parse(VT, "ip", 200, vt_doc(3))))
        self.assertIn("No data", lg.verdict_text(self.parse(VT, "ip", 404, b"")))
        self.assertIn("rejected", lg.verdict_text(self.parse(VT, "ip", 401, b"")))
        self.assertIn("not proof", lg.CAUTION)
        self.assertIn("does not mean safe", lg.CAUTION)

    def test_demo_fetch_answers_every_builtin_in_its_own_shape(self):
        bad = "198.51.100.9"
        for p in BUILTINS.values():
            req = lg.build_request(p, "ip", bad, "DEMO-KEY-0000")
            st, body = lg.demo_fetch(req)
            r = self.parse(p, "ip", st, body, bad)
            self.assertEqual(r["sev"], "High", p.id)
        self.assertEqual(self.parse(GREY, "ip", *lg.demo_fetch(lg.build_request(GREY, "ip", "203.0.113.5", None)), "203.0.113.5")["status"], "notfound")


class FetchOverRealTlsTests(unittest.TestCase):
    """default_fetch against a local HTTPS server with a self-signed certificate: no internet involved."""
    @classmethod
    def setUpClass(cls):
        import shutil
        import subprocess
        import ssl
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        if not shutil.which("openssl"):
            raise unittest.SkipTest("openssl command not available")
        cls.tmp = tempfile.TemporaryDirectory()
        cert, key = os.path.join(cls.tmp.name, "c.pem"), os.path.join(cls.tmp.name, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "2",
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
        cls.cert, cls.seen = cert, []
        outer = cls

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                outer.seen.append({"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body})
                if self.path.startswith("/redirect"):
                    self.send_response(302)
                    self.send_header("Location", "/lookup?indicator=elsewhere")
                    self.end_headers()
                elif self.path.startswith("/huge"):
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"x" * 2_500_000)
                elif self.path.startswith("/notfound"):
                    self.send_response(404)
                    self.end_headers()
                elif self.path.startswith("/limited"):
                    self.send_response(429)
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"risk": {"score": 91, "reports": 12}, "asn": {"name": "TEST-AS"}}).encode())
            do_GET = do_POST = _reply

        cls.server = HTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        cls.server.socket = ctx.wrap_socket(cls.server.socket, server_side=True)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(3)
        cls.tmp.cleanup()

    def setUp(self):
        self.seen.clear()
        base = "https://127.0.0.1:%d" % self.port
        self.p = lg.validate_provider(custom_spec(url=base + "/lookup?indicator={value}", ca_file=self.cert,
                                                  headers={"Authorization": "Bearer {key}"}, rate={"rpm": 60},
                                                  parse={"mode": "score", "score": "risk.score", "high_min": 80, "low_min": 40,
                                                         "owner": ["asn.name"], "detail": "risk ${risk.score}, ${risk.reports} reports"}))

    def test_get_with_key_header_and_verified_tls(self):
        req = lg.build_request(self.p, "ip", "8.8.8.8", "SECRETKEY123")
        st, body = lg.default_fetch(req)
        self.assertEqual(st, 200)
        self.assertEqual(self.seen[0]["path"], "/lookup?indicator=8.8.8.8")
        self.assertEqual(self.seen[0]["headers"]["Authorization"], "Bearer SECRETKEY123")
        r = lg.parse_provider_response(self.p, "ip", "8.8.8.8", st, body, 1.0)
        self.assertEqual((r["sev"], r["score"]), ("High", 91.0))

    def test_certificate_is_verified_so_an_unknown_ca_fails(self):
        req = lg.build_request(self.p, "ip", "8.8.8.8", "SECRETKEY123")
        req["ca_file"] = None                                   # system trust store does not know the test certificate
        st, body = lg.default_fetch(req)
        self.assertEqual(st, 0)
        self.assertIn(b"Network error", body)
        self.assertEqual(self.seen, [])                         # nothing, including the key, was sent

    def test_redirects_are_never_followed(self):
        p = lg.validate_provider(custom_spec(url="https://127.0.0.1:%d/redirect?i={value}" % self.port, ca_file=self.cert))
        st, _ = lg.default_fetch(lg.build_request(p, "ip", "8.8.8.8", "SECRETKEY123"))
        self.assertEqual(st, 302)
        self.assertEqual(len(self.seen), 1)                     # the Location target was not requested

    def test_response_size_is_capped_and_statuses_pass_through(self):
        for path, want in (("/huge", 200), ("/notfound", 404), ("/limited", 429)):
            p = lg.validate_provider(custom_spec(url="https://127.0.0.1:%d%s?i={value}" % (self.port, path), ca_file=self.cert))
            st, body = lg.default_fetch(lg.build_request(p, "ip", "8.8.8.8", "SECRETKEY123"))
            self.assertEqual(st, want)
            self.assertLessEqual(len(body), 1_000_000)

    def test_post_sends_json_body(self):
        p = lg.validate_provider({"id": "post-tip", "name": "Post", "types": ["domain"], "method": "POST", "key_required": False,
                                  "url": "https://127.0.0.1:%d/lookup" % self.port, "ca_file": self.cert,
                                  "body": '{"q": "{value}"}', "parse": {"mode": "score", "score": "risk.score", "high_min": 50}})
        st, _ = lg.default_fetch(lg.build_request(p, "domain", "example.com", None))
        self.assertEqual(st, 200)
        self.assertEqual((self.seen[0]["method"], json.loads(self.seen[0]["body"])), ("POST", {"q": "example.com"}))
        self.assertEqual(self.seen[0]["headers"]["Content-Type"], "application/json")

    def test_urls_outside_the_providers_host_are_refused(self):
        req = lg.build_request(self.p, "ip", "8.8.8.8", "SECRETKEY123")
        for url in ("https://evil.example/lookup?indicator=1", "http://127.0.0.1:%d/lookup" % self.port, "file:///etc/passwd", ""):
            st, body = lg.default_fetch(dict(req, url=url))
            self.assertEqual(st, 0, url)
            self.assertIn(b"refused", body)
        self.assertEqual(self.seen, [])

    def test_service_end_to_end_over_tls(self):
        results = queue.Queue()
        cache = lg.IntelCache(persist=False)
        svc = lg.IntelService(cache, results)                   # real default_fetch, real TLS, local server
        svc.interval_override = 0.0
        svc.configure({"my-tip": self.p}, {"my-tip": {"enabled": True}}, {"my-tip": "SECRETKEY123"}, True)
        self.assertEqual(svc.submit("ip", "8.8.8.8", "chrome.exe"), "queued")
        svc.process("my-tip", svc.workers["my-tip"].jobs.get_nowait())
        r = results.get_nowait()
        self.assertEqual((r["status"], r["sev"], r["ctx"], r["owner"]), ("ok", "High", "chrome.exe", "TEST-AS"))
        self.assertEqual(svc.submit("ip", "8.8.8.8", "again"), "cached")
        self.assertEqual(len(self.seen), 1)


class IntelStorageTests(unittest.TestCase):
    def mkres(self, p=VT, kind="ip", q="8.8.8.8", t=1000.0, mal=0):
        return lg.parse_provider_response(p, kind, q, 200, vt_doc(mal), t)

    def test_cache_ttl_per_provider_and_peek(self):
        clk = FakeClock()
        c = lg.IntelCache(persist=False, clock=clk)
        c.put(self.mkres(t=clk()))
        self.assertIsNotNone(c.get(VT, "ip", "8.8.8.8"))
        clk.t += 86400 + 1
        self.assertIsNone(c.get(VT, "ip", "8.8.8.8"))            # expired for decisions
        self.assertIsNotNone(c.peek("virustotal", "ip", "8.8.8.8"))   # still shown for display
        c.put(self.mkres(kind="file", q="a" * 64, t=clk()))
        clk.t += 6 * 86400
        self.assertIsNotNone(c.get(VT, "file", "a" * 64))        # files live 7 days by default
        short = lg.validate_provider(custom_spec(ttl_hours=1))
        c.put(dict(self.mkres(t=clk()), provider="my-tip"))
        clk.t += 3601
        self.assertIsNone(c.get(short, "ip", "8.8.8.8"))

    def test_providers_are_cached_independently(self):
        c = lg.IntelCache(persist=False)
        c.put(self.mkres(VT))
        c.put(lg.parse_provider_response(ABUSE, "ip", "8.8.8.8", 200, abuse_doc(80), 1000.0))
        self.assertEqual(sorted(r["provider"] for r in c.peek_all("ip", "8.8.8.8")), ["abuseipdb", "virustotal"])
        self.assertEqual(c.peek_all("ip", "1.1.1.1"), [])

    def test_only_ok_and_notfound_are_cached(self):
        c = lg.IntelCache(persist=False)
        for code in (429, 500, 0, 401):
            c.put(lg.parse_provider_response(VT, "ip", "8.8.8.8", code, b"", 1.0))
        self.assertEqual(len(c.entries), 0)
        c.put(lg.parse_provider_response(VT, "ip", "8.8.8.8", 404, b"", 1.0))
        self.assertEqual(len(c.entries), 1)

    def test_persistence_round_trip_and_atomic_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sub", "intel_cache.json")
            clk = FakeClock()
            c = lg.IntelCache(path=path, clock=clk)
            r = self.mkres(t=clk(), mal=4)
            r["ctx"] = "chrome.exe"
            c.put(r)
            c.bump("virustotal")
            c.bump("virustotal")
            c.bump("abuseipdb")
            self.assertTrue(c.save())
            self.assertEqual([f for f in os.listdir(os.path.dirname(path)) if f.endswith(".tmp")], [])
            c2 = lg.IntelCache(path=path, clock=clk)
            c2.load()
            got = c2.get(VT, "ip", "8.8.8.8")
            self.assertEqual((got["mal"], got["sev"], got["ctx"]), (4, "High", "chrome.exe"))
            self.assertEqual((c2.used_today("virustotal"), c2.used_today("abuseipdb"), c2.total_used_today()), (2, 1, 3))
            with open(path) as fh:
                raw = fh.read().lower()
            self.assertNotIn("apikey", raw)
            self.assertNotIn("x-apikey", raw)

    def test_corrupt_old_and_hostile_cache_files(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "c.json")
            _w(path, b"{broken")
            c = lg.IntelCache(path=path)
            c.load()
            self.assertEqual(len(c.entries), 0)
            self.assertTrue(os.path.exists(path + ".bad"))
            self.assertIn("set aside", c.warning)
            _w(path, json.dumps({"version": 1, "entries": {"ip:8.8.8.8": {}}}).encode())     # an older layout is ignored
            c = lg.IntelCache(path=path)
            c.load()
            self.assertEqual(len(c.entries), 0)
            good = self.mkres(t=5.0)
            ents = {"virustotal|ip|8.8.8.8": good,
                    "virustotal|ip|1.1.1.1": dict(good, q="1.1.1.1", mal="lots"),
                    "virustotal|ip|9.9.9.9": dict(good, q="9.9.9.9", kind="exe"),
                    "mismatch|key": good,
                    "virustotal|ip|2.2.2.2": dict(good, q="2.2.2.2", status="ratelimited"),
                    "virustotal|ip|3.3.3.3": dict(good, q="3.3.3.3", sev="Catastrophic"),
                    "../evil|ip|4.4.4.4": dict(good, provider="../evil", q="4.4.4.4"),
                    "virustotal|ip|5.5.5.5": dict(good, q="5.5.5.5", extras={"a": 1})}
            _w(path, json.dumps({"version": 2, "usage": {"date": "x" * 99, "counts": {"virustotal": -5, "../x": 3, "abuseipdb": "many"}},
                                 "entries": ents}).encode())
            c = lg.IntelCache(path=path)
            c.load()
            self.assertEqual(list(c.entries), ["virustotal|ip|8.8.8.8"])
            self.assertEqual(c.usage["counts"], {})

    def test_daily_counters_roll_over_per_provider_and_cache_is_bounded(self):
        clk = FakeClock()
        c = lg.IntelCache(persist=False, clock=clk)
        c.bump("virustotal")
        c.bump("virustotal")
        c.bump("abuseipdb")
        self.assertEqual((c.used_today("virustotal"), c.used_today("abuseipdb")), (2, 1))
        clk.t += 86400 * 2
        self.assertEqual((c.used_today("virustotal"), c.total_used_today()), (0, 0))
        for i in range(lg.IntelCache.MAX + 50):
            c.put(self.mkres(q="10.%d.%d.1" % (i // 250, i % 250), t=float(i)))
        self.assertLessEqual(len(c.entries), lg.IntelCache.MAX)

    def test_key_store_per_provider(self):
        k1, k2 = "a1B2" * 8, "z9.Y-8_" + "x" * 12
        with tempfile.TemporaryDirectory() as d:
            ks = lg.KeyStore(os.path.join(d, "k", "keys.json"))
            self.assertEqual((ks.exists("virustotal"), ks.load("virustotal"), ks.ids()), (False, None, []))
            ks.save("virustotal", k1)
            ks.save("my-tip", k2)
            if os.name != "nt":
                self.assertEqual(ks.scheme, "plain")
                self.assertEqual(os.stat(ks.path).st_mode & 0o077, 0)         # owner-only
            self.assertEqual((ks.load("virustotal"), ks.load("my-tip"), ks.ids()), (k1, k2, ["my-tip", "virustotal"]))
            ks.clear("virustotal")
            self.assertEqual((ks.load("virustotal"), ks.load("my-tip")), (None, k2))   # removing one keeps the other
            ks.clear("virustotal")
            ks.clear("my-tip")
            self.assertFalse(os.path.exists(ks.path))
            for bad in ("", "short", "has space " + "a" * 40, "newline\n" + "a" * 40, "a" * 300, "key;" + "a" * 40,
                        "\u00e9" * 40, "{braces}" + "a" * 20, 'quo"te' + "a" * 20):
                with self.assertRaises(ValueError, msg=repr(bad)):
                    ks.save("virustotal", bad)
            with self.assertRaises(ValueError):
                ks.save("../evil", k1)
            _w(ks.path, b"garbage")
            self.assertEqual((ks.load("virustotal"), ks.ids()), (None, []))
            _w(ks.path, json.dumps({"v": 2, "keys": {"virustotal": {"scheme": "plain", "data": "!!!notbase64"}}}).encode())
            self.assertIsNone(ks.load("virustotal"))

    def test_keys_never_written_to_config(self):
        key = "z9Y8" * 8
        with tempfile.TemporaryDirectory() as d:
            cfgp = os.path.join(d, "config.json")
            lg.save_config(dict(lg.DEFAULT_CONFIG, ti_enabled=True, providers={"virustotal": {"enabled": True, "rpm": 3}}), cfgp)
            lg.KeyStore(os.path.join(d, "keys.json")).save("virustotal", key)
            with open(cfgp) as fh:
                raw = fh.read()
            self.assertNotIn(key, raw)
            self.assertEqual(json.loads(raw)["providers"], {"virustotal": {"enabled": True, "rpm": 3}})

    def test_config_defaults_validation_and_legacy_migration(self):
        d = lg.DEFAULT_CONFIG
        self.assertEqual((d["ti_enabled"], d["ti_auto_ip"], d["ti_auto_domain"], d["ti_auto_hash"], d["providers"]), (False,) * 4 + ({},))
        cfg = lg.validate_config({"ti_enabled": "yes", "ti_auto_ip": 1, "providers": {"Bad Id": {"enabled": True}, "ok-id": {"enabled": "yes", "rpm": 0, "daily": 10 ** 9, "x": 1}, "x": {}, "virustotal": [1]}})
        self.assertEqual((cfg["ti_enabled"], cfg["ti_auto_ip"], cfg["providers"]), (False, False, {"ok-id": {}}))
        cfg = lg.validate_config({"ti_enabled": True, "providers": {"abuseipdb": {"enabled": True, "rpm": 10, "daily": 100}}})
        self.assertEqual((cfg["ti_enabled"], cfg["providers"]["abuseipdb"]), (True, {"enabled": True, "rpm": 10, "daily": 100}))
        old = lg.validate_config({"vt_enabled": True, "vt_auto_ip": True, "vt_rpm": 4})   # settings from version 0.1.x
        self.assertEqual((old["ti_enabled"], old["ti_auto_ip"], old["providers"]), (True, True, {"virustotal": {"enabled": True}}))
        self.assertEqual(lg.validate_config({"providers": [1, 2]})["providers"], {})


class IntelServiceTests(unittest.TestCase):
    def setUp(self):
        self.clk = FakeClock()
        self.cache = lg.IntelCache(persist=False, clock=self.clk)
        self.results = queue.Queue()
        self.calls = []
        self.answers = {"www.virustotal.com": lambda req: (200, vt_doc(0, 0)),
                        "api.abuseipdb.com": lambda req: (200, abuse_doc(0)),
                        "api.greynoise.io": lambda req: (404, b"")}
        self._orig = lg.default_fetch
        lg.default_fetch = forbid_real_network

        def fetch(req):
            self.calls.append(req)
            return self.answers[urllib_host(req["url"])](req)
        self.svc = lg.IntelService(self.cache, self.results, clock=self.clk, wait=self.clk.wait, fetch=fetch)
        self.settings = {"virustotal": {"enabled": True}, "abuseipdb": {"enabled": True}, "greynoise": {"enabled": False}}
        self.keys = {"virustotal": "V" * 32, "abuseipdb": "A" * 32}
        self.configure()

    def configure(self, **over):
        self.svc.configure(BUILTINS, over.get("settings", self.settings), over.get("keys", self.keys), over.get("master", True))

    def tearDown(self):
        lg.default_fetch = self._orig

    def run_all(self):
        for pid, w in list(self.svc.workers.items()):
            while not w.jobs.empty():
                self.svc.process(pid, w.jobs.get_nowait())

    def drain(self):
        out = []
        while not self.results.empty():
            out.append(self.results.get_nowait())
        return out

    def test_fan_out_only_to_enabled_providers_that_handle_the_type(self):
        self.assertEqual(self.svc.submit("ip", "8.8.8.8", "chrome.exe"), "queued")
        self.assertEqual(self.svc.submit("file", "a" * 64, "x.exe"), "queued")
        self.assertEqual(self.svc.submit("domain", "example.com", "DNS answer"), "queued")
        self.run_all()
        hosts = sorted((urllib_host(c["url"]), c["url"].rsplit("/", 1)[-1]) for c in self.calls)
        self.assertEqual(hosts, sorted([("www.virustotal.com", "8.8.8.8"), ("api.abuseipdb.com", "check?ipAddress=8.8.8.8&maxAgeInDays=90"),
                                        ("www.virustotal.com", "a" * 64), ("www.virustotal.com", "example.com")]))
        self.assertTrue(all(c["url"].startswith(c["prefix"]) and c["url"].startswith("https://") for c in self.calls))
        self.assertEqual(sorted({r["provider"] for r in self.drain()}), ["abuseipdb", "virustotal"])

    def test_keys_go_only_to_their_own_provider(self):
        self.svc.submit("ip", "8.8.8.8")
        self.run_all()
        by_host = {urllib_host(c["url"]): c for c in self.calls}
        self.assertEqual(by_host["www.virustotal.com"]["headers"]["x-apikey"], "V" * 32)
        self.assertEqual(by_host["api.abuseipdb.com"]["headers"]["Key"], "A" * 32)
        for c in self.calls:
            self.assertNotIn(("A" * 32 if "virustotal" in c["url"] else "V" * 32), json.dumps(c["headers"]) + c["url"])

    def test_master_switch_disabled_provider_and_missing_key(self):
        self.configure(master=False)
        self.assertEqual(self.svc.submit("ip", "8.8.8.8"), "none")
        self.configure(settings={"virustotal": {"enabled": False}, "abuseipdb": {"enabled": False}})
        self.assertEqual(self.svc.submit("ip", "8.8.8.8"), "none")
        self.configure(keys={})
        self.assertEqual(self.svc.submit("ip", "8.8.8.8"), "none")                  # required keys are missing
        self.assertEqual(self.svc.status_of("virustotal"), "Needs an API key")
        self.configure(settings={"greynoise": {"enabled": True}}, keys={})
        self.assertEqual(self.svc.submit("ip", "8.8.8.8"), "queued")                # GreyNoise key is optional
        self.run_all()
        self.assertEqual(len(self.calls), 1)
        self.assertNotIn("key", self.calls[0]["headers"])
        self.assertEqual(self.calls, [c for c in self.calls if urllib_host(c["url"]) == "api.greynoise.io"])

    def test_rate_limits_are_per_provider(self):
        for ip in ("8.8.8.8", "8.8.4.4"):
            self.svc.submit("ip", ip)
        self.run_all()
        self.assertEqual(len(self.calls), 4)
        waits = [w for w in self.clk.waits if w > 0]
        self.assertEqual(len(waits), 2)                                              # one wait per provider, not shared
        self.assertTrue(any(abs(w - 15.0) < 0.5 for w in waits))                     # VirusTotal: 4/min
        self.assertTrue(any(abs(w - 6.0) < 0.5 for w in waits))                      # AbuseIPDB: 10/min

    def test_user_limits_override_provider_defaults(self):
        self.configure(settings={"virustotal": {"enabled": True, "rpm": 60, "daily": 2}})
        for ip in ("8.8.8.8", "8.8.4.4", "1.1.1.1"):
            self.svc.submit("ip", ip)
        self.run_all()
        vt = [c for c in self.calls if "virustotal" in c["url"]]
        self.assertEqual(len(vt), 2)                                                 # daily cap of 2
        stubs = [r for r in self.drain() if r["status"] == "dailylimit"]
        self.assertEqual(len(stubs), 1)
        self.assertIn("Daily limit", self.svc.status_of("virustotal"))

    def test_cache_hits_avoid_requests_and_manual_cached_results_are_emitted(self):
        self.svc.submit("ip", "8.8.8.8", "chrome.exe")
        self.run_all()
        n = len(self.calls)
        self.drain()
        self.assertEqual(self.svc.submit("ip", "8.8.8.8", "again"), "cached")
        self.assertEqual(self.drain(), [])                                           # automatic: nothing re-emitted
        self.assertEqual(self.svc.submit("ip", "8.8.8.8", "manual check", manual=True), "cached")
        self.assertEqual(len(self.drain()), 2)
        self.run_all()
        self.assertEqual(len(self.calls), n)

    def test_rate_limited_answers_back_off_and_retry_then_give_up(self):
        self.configure(settings={"virustotal": {"enabled": True}})
        self.answers["www.virustotal.com"] = lambda req: (429, b"")
        self.svc.submit("ip", "8.8.8.8")
        self.run_all()
        self.assertEqual(len(self.calls), 3)
        self.assertGreaterEqual(sum(self.clk.waits), 120)
        self.assertEqual([r["status"] for r in self.drain()], ["ratelimited"])
        self.assertEqual(len(self.cache.entries), 0)

    def test_a_rejected_key_stops_only_that_provider(self):
        self.answers["www.virustotal.com"] = lambda req: (401, b"")
        self.svc.submit("ip", "8.8.8.8")
        self.svc.submit("ip", "8.8.4.4")
        self.run_all()
        self.assertEqual(len([c for c in self.calls if "virustotal" in c["url"]]), 1)
        self.assertEqual(len([c for c in self.calls if "abuseipdb" in c["url"]]), 2)  # the other provider carries on
        self.assertTrue(self.svc.workers["virustotal"].key_rejected)
        self.assertEqual(self.svc.status_of("virustotal"), "API key rejected")
        self.assertEqual(self.svc.submit("ip", "1.1.1.1"), "queued")                  # only AbuseIPDB is still usable
        self.configure(keys={"virustotal": "N" * 32, "abuseipdb": "A" * 32})
        self.assertFalse(self.svc.workers["virustotal"].key_rejected)                 # a new key clears the rejection

    def test_not_found_is_cached_and_reported_without_verdict(self):
        self.configure(settings={"greynoise": {"enabled": True}})
        self.svc.submit("ip", "9.9.9.9", "svc")
        self.run_all()
        r = self.drain()[0]
        self.assertEqual((r["provider"], r["status"], r["sev"]), ("greynoise", "notfound", "Unknown"))
        self.assertEqual(self.svc.submit("ip", "9.9.9.9"), "cached")

    def test_duplicates_queue_bound_and_manual_priority(self):
        self.assertEqual(self.svc.submit("ip", "8.8.8.8"), "queued")
        self.assertEqual(self.svc.submit("ip", "8.8.8.8"), "duplicate")
        for i in range(lg.IntelService.MAX_QUEUE + 20):
            self.svc.submit("ip", "20.%d.%d.1" % (i // 250, i % 250))
        self.assertEqual(self.svc.submit("ip", "30.30.30.30"), "full")
        self.assertEqual(self.svc.submit("ip", "9.9.9.9", manual=True), "queued")     # manual bypasses the bound
        self.assertEqual(self.svc.workers["virustotal"].jobs.get_nowait()[3], "9.9.9.9")   # and goes first

    def test_file_hashing_sends_only_the_hash(self):
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            exe = os.path.join(d, "tool.exe")
            _w(exe, b"MZ fake program bytes")
            want = hashlib.sha256(b"MZ fake program bytes").hexdigest()
            self.assertEqual(self.svc.process_path(exe, "tool.exe"), "queued")
            self.run_all()
            self.assertEqual(self.calls[0]["url"], "https://www.virustotal.com/api/v3/files/" + want)
            self.assertNotIn(d, self.calls[0]["url"] + json.dumps(self.calls[0]["headers"]))   # the path never leaves the machine
            self.assertEqual(self.drain()[0]["ctx"], "tool.exe")
            self.assertEqual(self.svc.process_path(os.path.join(d, "missing.exe"), "x"), "skipped")
        self.assertEqual(len(self.calls), 1)

    def test_submit_path_needs_a_provider_that_handles_files(self):
        self.configure(settings={"abuseipdb": {"enabled": True}}, keys={"abuseipdb": "A" * 32})
        self.assertEqual(self.svc.submit_path("/tmp/x"), "none")                      # AbuseIPDB handles IPs only
        self.configure()
        self.assertEqual(self.svc.submit_path("/tmp/x"), "queued")

    def test_worker_thread_survives_a_failing_provider_and_stops_cleanly(self):
        def boom(req):
            raise RuntimeError("boom")
        svc = lg.IntelService(self.cache, self.results, fetch=boom)
        svc.interval_override = 0.0
        svc.configure(BUILTINS, {"virustotal": {"enabled": True}}, {"virustotal": "V" * 32}, True)
        svc.start()
        svc.submit("ip", "8.8.8.8")
        import time as _t
        for _ in range(60):
            if svc.workers["virustotal"].status.startswith("Error"):
                break
            _t.sleep(0.05)
        self.assertTrue(svc.workers["virustotal"].status.startswith("Error"))
        self.assertTrue(svc.workers["virustotal"].thread.is_alive())
        svc.stop()
        for w in svc.workers.values():
            w.thread.join(3)
        svc.hash_thread.join(3)
        self.assertFalse(any(w.thread.is_alive() for w in svc.workers.values()))

    def test_stop_during_wait_abandons_the_job(self):
        svc = lg.IntelService(self.cache, self.results, clock=self.clk, wait=lambda s: True,
                              fetch=lambda req: self.calls.append(req) or (200, vt_doc()))
        svc.configure(BUILTINS, {"virustotal": {"enabled": True}}, {"virustotal": "V" * 32}, True)
        svc.workers["virustotal"].last_call = self.clk()
        svc.submit("ip", "8.8.8.8")
        svc.process("virustotal", svc.workers["virustotal"].jobs.get_nowait())
        self.assertEqual(self.calls, [])

    def test_removed_providers_stop_receiving_work(self):
        self.svc.configure({"virustotal": VT}, {"virustotal": {"enabled": True}}, {"virustotal": "V" * 32}, True)
        self.assertNotIn("abuseipdb", self.svc.workers)
        self.assertEqual(self.svc.submit("ip", "8.8.8.8"), "queued")
        self.run_all()
        self.assertEqual([urllib_host(c["url"]) for c in self.calls], ["www.virustotal.com"])


def urllib_host(url):
    import urllib.parse
    return urllib.parse.urlsplit(url).hostname


class FindingsAggregationTests(unittest.TestCase):
    def res(self, p, q, sev, t, ctx="", kind="ip", status="ok"):
        return {"provider": p, "kind": kind, "q": q, "t": t, "status": status, "sev": sev, "ctx": ctx}

    def test_groups_worst_severity_and_flagged_by(self):
        g = lg.aggregate_findings([
            self.res("virustotal", "1.1.1.1", "High", 100, "chrome.exe"),
            self.res("abuseipdb", "1.1.1.1", "None", 120, "chrome.exe"),
            self.res("greynoise", "1.1.1.1", "Unknown", 110, status="notfound"),
            self.res("virustotal", "2.2.2.2", "None", 90, "DNS answer"),
            self.res("virustotal", "e.com", "Review", 80, "svc", kind="domain")])
        by = {x["q"]: x for x in g}
        self.assertEqual([x["q"] for x in g], ["1.1.1.1", "2.2.2.2", "e.com"])        # newest first
        self.assertEqual((by["1.1.1.1"]["sev"], by["1.1.1.1"]["flagged_by"], by["1.1.1.1"]["ok_count"], by["1.1.1.1"]["t"]),
                         ("High", ["virustotal"], 2, 120))
        self.assertEqual(by["2.2.2.2"]["sev"], "None")
        self.assertEqual(by["e.com"]["sev"], "Review")
        only_nf = lg.aggregate_findings([self.res("greynoise", "3.3.3.3", "Unknown", 1, status="notfound")])
        self.assertEqual(only_nf[0]["sev"], "Unknown")
        self.assertEqual(lg.aggregate_findings([]), [])
        self.assertEqual(lg.worst_severity(["None", "Low", "Unknown"]), "Low")
        self.assertEqual(lg.worst_severity([]), "Unknown")

    def test_summary_counts_hours_top_and_software(self):
        now = 1_700_000_000.0
        rs = [self.res("virustotal", "1.1.1.1", "High", now - 100, "chrome.exe"),
              self.res("abuseipdb", "1.1.1.1", "High", now - 100, "chrome.exe"),
              self.res("virustotal", "2.2.2.2", "None", now - 3700, "chrome.exe"),
              self.res("virustotal", "3.3.3.3", "Low", now - 7300, "updater.exe"),
              self.res("virustotal", "4.4.4.4", "Review", now - 99 * 3600, "manual check"),
              self.res("virustotal", "e.com", "None", now - 50, "DNS answer", kind="domain")]
        s = lg.intel_summary(lg.aggregate_findings(rs), now, hours=24)
        self.assertEqual(s["counts"], {"High": 1, "Low": 1, "Review": 1, "None": 2, "Unknown": 0})
        self.assertEqual((s["total"], s["flagged_total"]), (5, 3))
        self.assertEqual(len(s["checked_hourly"]), 24)
        self.assertEqual((s["checked_hourly"][-1], s["flagged_hourly"][-1]), (2, 1))   # 1.1.1.1 and e.com this hour
        self.assertEqual((s["checked_hourly"][-2], s["flagged_hourly"][-2]), (1, 0))
        self.assertEqual(sum(s["checked_hourly"]), 4)                                  # the 99-hour-old one is outside the window
        self.assertEqual([g["q"] for g in s["top"]], ["1.1.1.1", "3.3.3.3", "4.4.4.4"])
        self.assertEqual(s["software"], {
            "chrome.exe": {"checked": 2, "flagged": 1, "worst": "High", "flagged_items": [("1.1.1.1", "High")]},
            "updater.exe": {"checked": 1, "flagged": 1, "worst": "Low", "flagged_items": [("3.3.3.3", "Low")]}})   # pseudo contexts are not software


def _lum(hex_):
    def ch(v):
        v /= 255.0
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    r, g, b = (int(hex_[i:i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)


def contrast(a, b):
    hi, lo = sorted((_lum(a), _lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


class ThemeAccessibilityTests(unittest.TestCase):
    """The Frutiger Aero palettes must stay readable (WCAG AA, 4.5:1) in light and dark mode."""

    def test_text_pairs_meet_aa(self):
        for name, t in lg.THEMES.items():
            for fg, bg in (("fg", "panel"), ("fg", "bg"), ("muted", "panel"), ("muted", "bg"), ("accent_fg", "accent"),
                           ("accent_fg", "accent_hover"), ("selfg", "sel"), ("fg", "head"), ("fg", "btn"), ("fg", "btn_hover"),
                           ("side_fg", "side"), ("side_fg", "side_hover"), ("nav_selfg", "nav_sel"), ("accent_hover", "bg"), ("accent", "panel"),
                           ("fg", "sevhigh"), ("fg", "sevlow"), ("fg", "sevrev"), ("fg", "sevnone")):
                self.assertGreaterEqual(contrast(t[fg], t[bg]), 4.5, "%s: %s on %s" % (name, fg, bg))
            for tag, colour in t["tags"].items():
                self.assertGreaterEqual(contrast(t["fg"], colour), 4.5, "%s: row tag %s" % (name, tag))

    def test_severity_colours_are_distinct_and_readable(self):
        for name, t in lg.THEMES.items():
            self.assertEqual(sorted(t["sevcol"]), sorted(lg.SEVERITIES))
            self.assertEqual(len(set(t["sevcol"].values())), len(lg.SEVERITIES))        # never rely on one colour for two verdicts
            for sev, colour in t["sevcol"].items():
                self.assertGreaterEqual(contrast(colour, t["panel"]), 3.0, "%s: %s on panel" % (name, sev))   # graphics need 3:1
                self.assertGreaterEqual(contrast(lg.on_color(colour), colour), 4.5, "%s: badge %s" % (name, sev))

    def test_both_themes_define_the_same_keys(self):
        self.assertEqual(sorted(lg.THEMES["light"]), sorted(lg.THEMES["dark"]))
        for name in lg.PALETTES:
            self.assertEqual(len(lg.PALETTES[name]), 8)

    def test_verdict_vocabulary_covers_every_severity(self):
        for sev in lg.SEVERITIES:
            self.assertIn(sev, lg.SEV_LABEL)
            self.assertIn(sev, lg.SEV_MEANING)
        self.assertEqual({lg.SEV_LABEL[s] for s in ("High", "None", "Unknown")}, {"Malicious", "Clean", "Unknown"})


PROC_TCP = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    "   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 11111 1 0000 100 0 0 10 0\n"
    "   1: 0100007F:C350 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 22222 1 0000 20 4 30 10 -1\n"
    "   2: 0100007F:C351 0100007F:1F90 06 00000000:00000000 03:000001A4 00000000     0        0 0 3 0000 0\n"
    "garbage line\n"
    "   3: ZZZZ:0035 00000000:0000 0A 0 0 0 0 0 99 1\n")
PROC_TCP6 = (
    "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    "   0: 00000000000000000000000001000000:0050 00000000000000000000000001000000:D431 01 00000000:00000000 00:00000000 00000000  1000        0 33333 1 0000 20 4 30 10 -1\n")
PROC_UDP = (
    "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
    "  100: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 44444 2 0000 0\n"
    "  101: 0F00A8C0:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 55555 2 0000 0\n")


class LinuxAttributionTests(unittest.TestCase):
    def test_hex_addresses(self):
        self.assertEqual(lg._linux_addr("0100007F"), "127.0.0.1")
        self.assertEqual(lg._linux_addr("0F00A8C0"), "192.168.0.15")
        self.assertEqual(lg._linux_addr("00000000000000000000000001000000"), "::1")
        self.assertEqual(lg._linux_addr("B80D01200000000000000000" "01000000"), "2001:db8::1")

    def test_parse_tcp_tables(self):
        t = lg.parse_proc_net(PROC_TCP, False)
        self.assertEqual(t, {("127.0.0.1", 53, "0.0.0.0", 0): 11111, ("127.0.0.1", 50000, "127.0.0.1", 8080): 22222})
        t6 = lg.parse_proc_net(PROC_TCP6, False)
        self.assertEqual(t6, {("::1", 80, "::1", 54321): 33333})

    def test_parse_udp_tables_and_garbage(self):
        u = lg.parse_proc_net(PROC_UDP, True)
        self.assertEqual(u, {68: [("0.0.0.0", 44444)], 5353: [("192.168.0.15", 55555)]})
        for text in ("", "header only\n", "x\n" * 50, "\x00\xff" * 100):
            self.assertEqual(lg.parse_proc_net(text, False), {})
        rnd = random.Random(2)
        for _ in range(300):
            blob = "\n".join(" ".join("%x:%x" % (rnd.randrange(10 ** 6), rnd.randrange(70000)) for _ in range(rnd.randrange(12)))
                             for _ in range(5))
            lg.parse_proc_net(blob, bool(rnd.randrange(2)))

    def test_cgroup_service_names(self):
        self.assertEqual(lg.parse_cgroup_service("0::/system.slice/ssh.service\n"), "ssh")
        self.assertEqual(lg.parse_cgroup_service("0::/user.slice/user-1000.slice/user@1000.service/app.slice/pipewire.service\n"), "pipewire")
        self.assertEqual(lg.parse_cgroup_service("12:cpu:/x\n1:name=systemd:/system.slice/cron.service\n"), "cron")
        self.assertIsNone(lg.parse_cgroup_service("0::/user.slice/user-1000.slice/session-3.scope\n"))
        self.assertIsNone(lg.parse_cgroup_service("0::/.service\n"))
        self.assertIsNone(lg.parse_cgroup_service(""))
        self.assertNotIn("\x1b", lg.parse_cgroup_service("0::/system.slice/a\x1bb.service\n"))

    def test_unattributed_sockets_still_teach_local_addresses(self):
        a = lg.Attributor(lg.ProcessNames(lambda pid: None))
        a.update({("10.1.1.5", 40000, "93.184.216.34", 443): -1}, {5353: [("fe80::2", -1)]})
        self.assertEqual(a.local_addrs, {"10.1.1.5", "fe80::2"})
        d = lg.decode(lg.build_ipv4("10.1.1.5", "93.184.216.34", 6, lg.build_tcp(40000, 443, 0, 0, 2)), lg.LINK_RAW)
        self.assertEqual(a.lookup(d), ("", ""))                       # no owner known: stays blank, never guessed
        d = lg.decode(lg.build_ipv4("fe80::2", "ff02::fb", 17, lg.build_udp(5353, 5353, b"")) if False else
                      lg.build_ipv6("fe80::2", "ff02::fb", 17, lg.build_udp(5353, 5353, b"")), lg.LINK_RAW)
        self.assertEqual(a.lookup(d), ("", ""))

    def test_interface_listing_on_this_platform(self):
        ifs = lg.discover_interfaces(False)
        if sys.platform.startswith("linux"):
            self.assertTrue(all(i["kind"] in ("linux", "npcap") for i in ifs))
            self.assertIn("lo", [i["name"] for i in ifs])
            lo = [i["name"] for i in ifs].index("lo")
            self.assertEqual(lo, len(ifs) - 1)                       # loopback is listed last
        with self.assertRaises(OSError):
            lg.LinuxPacketBackend("bad name;rm").open()               # interface names are validated


def _can_open_packet_socket():
    if not sys.platform.startswith("linux"):
        return False
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        s.close()
        return True
    except OSError:
        return False


@unittest.skipUnless(_can_open_packet_socket(), "needs Linux with root or CAP_NET_RAW (run: sudo python3 -m unittest ...)")
class LinuxCaptureIntegrationTests(unittest.TestCase):
    def capture(self, send):
        import threading
        import time as _t
        got = []
        be = lg.LinuxPacketBackend("lo")
        be.open()
        stop = threading.Event()
        th = threading.Thread(target=be.run, args=(lambda ts, d, w: got.append((d, w)), stop))
        th.start()
        try:
            send()
            _t.sleep(0.4)
        finally:
            stop.set()
            th.join(3)
            be.close()
        return [(lg.decode(d, be.linktype), w) for d, w in got]

    def test_loopback_udp_counts_and_bytes_are_exact(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        def send():
            for _ in range(25):
                cli.sendto(b"x" * 1000, ("127.0.0.1", port))
        try:
            pk = self.capture(send)
        finally:
            srv.close()
            cli.close()
        mine = [(d, w) for d, w in pk if d.proto == "UDP" and d.dport == port]
        self.assertEqual(len(mine), 25)                               # every datagram once: no loss, no loopback duplicates
        self.assertEqual({w for _, w in mine}, {14 + 20 + 8 + 1000})
        self.assertTrue(all(d.src == d.dst == "127.0.0.1" for d, _ in mine))

    def test_loopback_ipv6_is_captured(self):
        try:
            srv = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            srv.bind(("::1", 0))
        except OSError:
            self.skipTest("no IPv6 loopback here")
        port = srv.getsockname()[1]
        cli = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            pk = self.capture(lambda: [cli.sendto(b"y" * 300, ("::1", port)) for _ in range(5)])
        finally:
            srv.close()
            cli.close()
        mine = [d for d, _ in pk if d.proto == "UDP" and d.dport == port]
        self.assertEqual((len(mine), mine[0].ipver, mine[0].src), (5, 6, "::1"))

    def test_tcp_traffic_is_attributed_to_this_process_end_to_end(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        sport = srv.getsockname()[1]
        cli = socket.create_connection(("127.0.0.1", sport))
        conn, _ = srv.accept()
        tcp, udp = lg._linux_read_connection_tables()
        key = ("127.0.0.1", cli.getsockname()[1], "127.0.0.1", sport)
        self.assertEqual(tcp.get(key), os.getpid())                   # real /proc: this very process owns the socket
        attr = lg.Attributor(lg.ProcessNames(lg._linux_query_image_name))
        attr.update(tcp, udp)
        self.assertIn("127.0.0.1", attr.local_addrs)

        def send():
            cli.sendall(b"z" * 5000)
            conn.recv(10000)
        try:
            pk = self.capture(send)
        finally:
            for s in (cli, conn, srv):
                s.close()
        data_pkts = [(d, w) for d, w in pk if d.l4 == "tcp" and d.dport == sport and "Len=0" not in d.info]
        total = sum(int(d.info.rsplit("Len=", 1)[1]) for d, _ in data_pkts)
        self.assertEqual(total, 5000)                                 # payload bytes seen == bytes sent
        d0 = data_pkts[0][0]
        label, why = attr.lookup(d0)
        want = os.path.basename(os.path.realpath(sys.executable))
        self.assertEqual(label, "%s (%d)" % (want, os.getpid()))
        self.assertIn("exact 4-tuple", why)
        st = lg.Stats({"127.0.0.1"})
        st.set_local(attr.local_addrs)
        for d, w in pk:
            p = lg.Packet(1.0, b"", w, d, attr.lookup(d)[0])
            st.add(p)
        self.assertIn(want, st.apps)
        self.assertGreaterEqual(st.apps[want].sent_bytes, 5000)



class DocumentationTests(unittest.TestCase):
    """Examples in the docs must really work, or users copy broken definitions."""

    def test_provider_examples_in_the_docs_validate(self):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
        import re as _re
        with open(os.path.join(root, "docs", "THREAT_INTEL_PROVIDERS.md"), encoding="utf-8") as fh:
            doc = fh.read()
        blocks = _re.findall(r"```json\n(.*?)```", doc, _re.S)
        full = [b for b in blocks if _re.search(r'^\s*"id"\s*:', b, _re.M)]
        self.assertGreaterEqual(len(full), 3)                         # generic, OTX and MISP examples
        ids = []
        for b in full:
            p = lg.validate_provider(json.loads(b))
            ids.append(p.id)
        self.assertEqual(sorted(ids), ["acme-tip", "my-misp", "otx-ipv4"])
        # the small parse fragments shown for each mode are valid when placed in a minimal definition
        for b in blocks:
            if '"parse"' in b and b not in full:
                frag = json.loads("{" + b + "}")
                spec = custom_spec(parse=frag["parse"])
                lg.validate_provider(spec)

    def test_every_doc_link_target_exists(self):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
        import re as _re
        for name in ("README.md", "docs/USER_GUIDE.md", "docs/THREAT_INTEL.md", "docs/THREAT_INTEL_PROVIDERS.md",
                     "docs/PRIVACY.md", "docs/TROUBLESHOOTING.md", "docs/RELEASING.md", "CONTRIBUTING.md", "SECURITY.md"):
            path = os.path.join(root, name)
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            for target in _re.findall(r"\]\(([^)#]+?)(?:#[^)]*)?\)", text):
                if target.startswith(("http://", "https://", "mailto:", "../../")):
                    continue
                self.assertTrue(os.path.exists(os.path.normpath(os.path.join(os.path.dirname(path), target))),
                                "%s links to missing %s" % (name, target))


class RenderingTests(unittest.TestCase):
    def test_corner_sprite_is_antialiased_and_correct(self):
        fill, edge, bg = "#0c0c0d", "#2a2a2d", "#000000"
        rows = lg.corner_rows(11, fill, edge, bg)
        self.assertEqual((len(rows), {len(r) for r in rows}), (11, {11}))
        close = lambda a, b: all(abs(int(a[i:i + 2], 16) - int(b[i:i + 2], 16)) <= 3 for i in (1, 3, 5))
        self.assertEqual(rows[0][0], bg)                      # the very corner is outside the shape
        self.assertEqual(rows[10][10], fill)                  # next to the card body: solid fill
        self.assertTrue(close(rows[10][0], edge), rows[10][0])   # the arc meets the left border (a hair of blending)
        self.assertTrue(close(rows[0][10], edge), rows[0][10])   # ... and the top border
        shades = {px for r in rows for px in r}
        self.assertGreater(len(shades), 8)                    # a hard-edged corner would have 3 colours
        for px in shades:                                     # every shade lies between the three real colours
            self.assertRegex(px, r"^#[0-9a-f]{6}$")
        thick = lg.corner_rows(11, fill, "#ff0000", bg, bw=2)  # a 2-pixel focus ring
        self.assertTrue(close(thick[10][0], "#ff0000"), thick[10][0])
        self.assertEqual(thick[10][1], "#ff0000")
        self.assertNotEqual(thick[10][2], "#ff0000")
        for r in (2, 4, 8, 14):
            self.assertEqual(len(lg.corner_rows(r, fill, edge, bg)), r)


class HardeningTests(unittest.TestCase):
    def deep(self, n=200000):
        return ("[" * n + "]" * n).encode()

    def test_oversized_and_absurdly_nested_files_are_set_aside_not_fatal(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = os.path.join(d, "config.json")
            _w(cfg, b'{"theme": "dark", "pad": "' + b"x" * 1_100_000 + b'"}')           # over the 1 MB cap
            c, warn = lg.load_config(cfg)
            self.assertEqual(c, lg.DEFAULT_CONFIG)
            self.assertIn("config.json.bad", warn)
            _w(cfg, self.deep())                                                          # hostile nesting
            c, warn = lg.load_config(cfg)
            self.assertEqual(c, lg.DEFAULT_CONFIG)
            self.assertIsNotNone(warn)
            cache = lg.IntelCache(path=os.path.join(d, "cache.json"))
            _w(cache.path, self.deep())
            cache.load()
            self.assertEqual((len(cache.entries), bool(cache.warning)), (0, True))
            ks = lg.KeyStore(os.path.join(d, "keys.json"))
            _w(ks.path, self.deep())
            self.assertEqual((ks.load("virustotal"), ks.ids()), (None, []))
            pd = os.path.join(d, "providers")
            os.makedirs(pd)
            _w(os.path.join(pd, "bomb.json"), self.deep(5000))
            found, problems = lg.load_custom_providers(pd)
            self.assertEqual((found, len(problems)), ({}, 1))
            spec, msg = (lambda v: v._validate_text(self.deep().decode()))(type("V", (), {"_validate_text": lg.ThreatIntelView._validate_text})())
            self.assertIsNone(spec)

    def test_provider_answers_with_hostile_nesting_do_not_raise(self):
        r = lg.parse_provider_response(VT, "ip", "8.8.8.8", 200, self.deep(), 1.0)
        self.assertEqual(r["status"], "error")
        r = lg.parse_provider_response(ABUSE, "ip", "8.8.8.8", 200, b'{"a":' * 100000, 1.0)
        self.assertEqual(r["status"], "error")

    def test_pcap_total_size_cap(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "big.pcap")
            hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            rec = struct.pack("<IIII", 0, 0, 1000, 1000) + b"x" * 1000
            _w(path, hdr + rec * 50)
            self.assertEqual(len(lg.read_pcap(path, max_bytes=100_000)[2]), 50)
            with self.assertRaises(ValueError) as cm:
                lg.read_pcap(path, max_bytes=20_000)
            self.assertIn("smaller capture", str(cm.exception))

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_private_folders_and_files_and_unpredictable_temp_names(self):
        with tempfile.TemporaryDirectory() as d:
            newdir = os.path.join(d, "InetGateway")
            lg.save_config(dict(lg.DEFAULT_CONFIG), os.path.join(newdir, "config.json"))
            self.assertEqual(os.stat(newdir).st_mode & 0o777, 0o700)              # only this user can enter
            self.assertEqual(os.stat(os.path.join(newdir, "config.json")).st_mode & 0o077, 0)
            victim = os.path.join(d, "victim.txt")
            _w(victim, b"precious")
            out = os.path.join(d, "out.csv")
            os.symlink(victim, out + ".tmp")                                         # the old, guessable temp name
            lg.export_csv(out, [], 0.0)
            lg.write_pcap(os.path.join(d, "o.pcap"), [], lg.LINK_RAW, 65535)
            with open(victim, "rb") as fh:
                self.assertEqual(fh.read(), b"precious")                              # the symlink was never followed
            self.assertEqual(sorted(f for f in os.listdir(d) if f.startswith(".inetgateway-")), [])
            self.assertEqual(os.stat(out).st_mode & 0o077, 0)                         # exports are private by default

    def test_a_failed_write_leaves_no_temp_file_behind(self):
        with tempfile.TemporaryDirectory() as d:
            class Boom:
                no, ts, wirelen = 1, 1.0, 1
                src = dst = proto = proc = info = ""
                @property
                def raw(self):
                    raise RuntimeError("boom")
            with self.assertRaises(RuntimeError):
                lg.write_pcap(os.path.join(d, "x.pcap"), [Boom()], lg.LINK_RAW, 65535)
            self.assertEqual(os.listdir(d), [])

    def test_tls_floor_and_secret_redaction_in_errors(self):
        import ssl
        import urllib.request
        import urllib.error
        seen = {}
        orig_ctx, orig_open = ssl.create_default_context, urllib.request.build_opener

        def spy_ctx(*a, **k):
            ctx = orig_ctx(*a, **k)
            seen["ctx"] = ctx
            return ctx

        class Opener:
            def open(self, req, timeout=None):
                raise urllib.error.URLError("a https://x/?k=SECRET%2BKEY%2F123 b https://x/?k=SECRET%2BKEY/123 c SECRET+KEY/123 d SECRET+KEY%2F123")
        ssl.create_default_context = spy_ctx
        urllib.request.build_opener = lambda *a, **k: Opener()
        try:
            p = lg.validate_provider(custom_spec(url="https://api.example.org/c?ip={value}&apikey={key}", headers={}))
            req = lg.build_request(p, "ip", "8.8.8.8", "SECRET+KEY/123")
            status, body = lg.default_fetch(req)
        finally:
            ssl.create_default_context, urllib.request.build_opener = orig_ctx, orig_open
        self.assertEqual(seen["ctx"].minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(status, 0)
        self.assertNotIn(b"SECRET", body)                                             # the key in any common encoding
        self.assertEqual(body.count(b"***"), 4)

    def test_result_queue_is_bounded_and_workers_never_block(self):
        results = queue.Queue(maxsize=2)
        cache = lg.IntelCache(persist=False)
        svc = lg.IntelService(cache, results, fetch=lambda req: (200, vt_doc(0)))
        svc.interval_override = 0.0
        svc.configure({"virustotal": VT}, {"virustotal": {"enabled": True}}, {"virustotal": "V" * 32}, True)
        for i in range(6):
            svc.submit("ip", "20.0.0.%d" % (i + 1))
        for _ in range(6):
            svc.process("virustotal", svc.workers["virustotal"].jobs.get_nowait())   # would hang if put() blocked
        self.assertEqual(results.qsize(), 2)

    def test_relative_paths_are_never_hashed(self):
        svc = lg.IntelService(lg.IntelCache(persist=False), queue.Queue(), fetch=lambda r: (200, vt_doc()))
        svc.configure({"virustotal": VT}, {"virustotal": {"enabled": True}}, {"virustotal": "V" * 32}, True)
        self.assertEqual(svc.submit_path("relative/tool.exe"), "skipped")
        self.assertEqual(svc.submit_path(os.path.abspath("tool.exe")), "queued")


class OfflineTests(unittest.TestCase):
    def test_importing_and_decoding_makes_no_network_calls(self):
        calls = []
        orig = socket.socket.connect
        socket.socket.connect = lambda self, *a, **k: calls.append(a)
        try:
            lg.decode(lg.build_ipv4("1.1.1.1", "2.2.2.2", 6, lg.build_tcp(1, 2, 0, 0, 2)), lg.LINK_RAW)
            lg.compile_filter("tcp ip==1.1.1.1")
        finally:
            socket.socket.connect = orig
        self.assertEqual(calls, [])

    def test_no_url_strings_in_source(self):
        with open(lg.__file__, encoding="utf-8") as fh:
            src = fh.read()
        import re as _re
        self.assertIsNone(_re.search(r"http://[A-Za-z0-9]", src))      # no plain-http address anywhere
        allowed = {"www.virustotal.com", "api.abuseipdb.com", "www.abuseipdb.com", "api.greynoise.io",
                   "viz.greynoise.io", "ti.example.org"}               # built-in providers + the documentation template
        hosts = set(_re.findall(r"https://([A-Za-z0-9][A-Za-z0-9.-]*)", src))
        self.assertEqual(hosts - allowed, set())

if __name__ == "__main__":
    unittest.main(verbosity=2)
