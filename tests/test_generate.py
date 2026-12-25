import gzip
import ipaddress
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import generate

THREE_COL = '''"1.0.0.0","1.0.0.255","AU"
"1.0.1.0","1.0.1.255","AU"
"1.0.2.0","1.0.2.255","CN"
"2001:db8::","2001:db8::ffff","DE"
"10.0.0.0","10.0.0.9","ZZ"
'''

SEVEN_COL = '''"1.0.0.0","1.0.0.255","OC","Oceania","AU","0","Australia"
"1.0.1.0","1.0.1.255","OC","Oceania","AU","0","Australia"
'''


def write(tmp, text, name="in.csv", gz=False):
    p = Path(tmp) / name
    if gz:
        with gzip.open(p, "wt") as f:
            f.write(text)
    else:
        p.write_text(text)
    return p


COUNTRY_V4 = '''"1.0.0.0","1.0.0.255","GB"
"1.0.4.0","1.0.7.255","GB"
"1.0.8.0","1.0.8.255","FR"
'''

ASN = '''"1.0.0.0","1.0.0.255","100","Alpha"
"1.0.4.0","1.0.8.255","200","Beta"
"2001:db8::","2001:db8::ff","100","Alpha"
'''


def build_with_providers(tmp, providers, asn=ASN):
    out = Path(tmp) / "out"
    rc = generate.main([
        "--input", str(write(tmp, COUNTRY_V4)), "--out", str(out), "--min-countries", "1",
        "--asn-input", str(write(tmp, asn, "asn.csv")),
        "--providers", str(write(tmp, json.dumps(providers), "providers.json")),
    ])
    return rc, out


def ranges_in(path):
    return [line.split('"')[1] for line in path.read_text().splitlines() if line.startswith('          - ')]


class ProviderTests(unittest.TestCase):
    def test_provider_files_stay_inside_country(self):
        with tempfile.TemporaryDirectory() as t:
            rc, out = build_with_providers(t, {"GB": {"alpha": [100], "beta": [200]}})
            self.assertEqual(rc, 0)
            folder = out / "traefik/providers/GB"
            self.assertEqual(ranges_in(folder / "alpha.v4.yml"), ["1.0.0.0/24"])
            self.assertEqual(ranges_in(folder / "beta.v4.yml"), ["1.0.4.0/22"])
            self.assertEqual(ranges_in(folder / "all.v4.yml"), ["1.0.4.0/22", "1.0.0.0/24"])
            self.assertIn("geo-allow-gb-alpha:", (folder / "alpha.v4.yml").read_text())
            self.assertIn("geo-allow-gb-providers:", (folder / "all.v4.yml").read_text())
            self.assertIn("IP to ASN Lite", (folder / "all.v4.yml").read_text())
            m = json.loads((out / "manifest.json").read_text())
            self.assertEqual(m["providers"]["GB"], {"alpha": 1, "beta": 1, "all": 2})
            self.assertEqual(len(m["asn_source"]["sha256"]), 64)
            self.assertIn("traefik/providers/GB/all.v4.yml", m["files"])

    def test_v4_country_file_is_largest_first(self):
        with tempfile.TemporaryDirectory() as t:
            rc, out = build_with_providers(t, {"GB": {"alpha": [100]}})
            path = out / "traefik/GB.v4.yml"
            self.assertEqual(ranges_in(path), ["1.0.4.0/22", "1.0.0.0/24"])
            self.assertIn("    geo-allow-gb:", path.read_text())
            self.assertEqual(ranges_in(out / "traefik/GB.yml"), ["1.0.0.0/24", "1.0.4.0/22"])

    def test_provider_without_ranges_fails(self):
        with tempfile.TemporaryDirectory() as t:
            rc, out = build_with_providers(t, {"GB": {"alpha": [100], "gone": [999]}})
            self.assertEqual(rc, 1)
            self.assertFalse(out.exists())

    def test_reserved_provider_name_fails(self):
        with tempfile.TemporaryDirectory() as t:
            rc, _ = build_with_providers(t, {"GB": {"all": [100]}})
            self.assertEqual(rc, 1)

    def test_shipped_provider_config_is_valid(self):
        self.assertIn("bt", generate.load_providers(generate.PROVIDERS_FILE)["GB"])


class GenerateTests(unittest.TestCase):
    def test_merge_and_cidr(self):
        with tempfile.TemporaryDirectory() as t:
            data, stats = generate.build(write(t, THREE_COL))
        self.assertEqual([str(n) for n in data["AU"][4]], ["1.0.0.0/23"])
        self.assertEqual([str(n) for n in data["CN"][4]], ["1.0.2.0/24"])
        self.assertEqual([str(n) for n in data["DE"][6]], ["2001:db8::/112"])
        self.assertNotIn("ZZ", data)
        self.assertEqual(stats["rows"], 5)

    def test_non_aligned_range(self):
        with tempfile.TemporaryDirectory() as t:
            p = write(t, '"1.0.0.1","1.0.0.6","AU"\n')
            data, _ = generate.build(p)
        self.assertEqual([str(n) for n in data["AU"][4]],
                         ["1.0.0.1/32", "1.0.0.2/31", "1.0.0.4/31", "1.0.0.6/32"])

    def test_address_count_preserved(self):
        with tempfile.TemporaryDirectory() as t:
            data, _ = generate.build(write(t, THREE_COL))
        total = sum(n.num_addresses for n in data["AU"][4])
        self.assertEqual(total, 512)

    def test_seven_column_and_gzip(self):
        with tempfile.TemporaryDirectory() as t:
            data, _ = generate.build(write(t, SEVEN_COL, "in.csv.gz", gz=True))
        self.assertEqual([str(n) for n in data["AU"][4]], ["1.0.0.0/23"])

    def test_header_row(self):
        with tempfile.TemporaryDirectory() as t:
            text = "ip_start,ip_end,continent,country_code\n1.0.0.0,1.0.0.255,OC,AU\n"
            data, _ = generate.build(write(t, text))
        self.assertIn("AU", data)

    def test_overlap_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            p = write(t, '"1.0.0.0","1.0.0.255","AU"\n"1.0.0.128","1.0.1.0","CN"\n')
            with self.assertRaises(ValueError):
                generate.build(p)
            data, stats = generate.build(p, allow_overlap=True)
        self.assertEqual(stats["overlaps"], 1)

    def test_same_country_overlap_allowed(self):
        with tempfile.TemporaryDirectory() as t:
            p = write(t, '"1.0.0.0","1.0.0.255","AU"\n"1.0.0.0","1.0.0.255","AU"\n')
            data, stats = generate.build(p)
        self.assertEqual(stats["overlaps"], 0)
        self.assertEqual([str(n) for n in data["AU"][4]], ["1.0.0.0/24"])

    def test_nft_elements(self):
        with tempfile.TemporaryDirectory() as t:
            src = write(t, '"1.0.0.0","1.0.0.255","AU"\n"1.0.2.0","1.0.2.255","AU"\n')
            out = Path(t) / "out"
            generate.main(["--input", str(src), "--out", str(out), "--min-countries", "1"])
            text = (out / "nft/AU.v4.nft").read_text()
        self.assertIn("add element inet geo au_v4 {\n  1.0.0.0/24,\n  1.0.2.0/24\n}", text)

    def test_bad_input(self):
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(ValueError):
                generate.build(write(t, '"1.0.0.0","1.0.0.255","Australia"\n'))
            with self.assertRaises(ValueError):
                generate.build(write(t, ""))

    def test_outputs_and_manifest(self):
        with tempfile.TemporaryDirectory() as t:
            src = write(t, THREE_COL)
            out = Path(t) / "out"
            rc = generate.main(["--input", str(src), "--out", str(out), "--min-countries", "1",
                                "--generated-at", "2026-11-14T00:00:00Z"])
            self.assertEqual(rc, 0)
            self.assertEqual((out / "lists/v4/AU.txt").read_text(), "1.0.0.0/23\n")
            self.assertEqual((out / "lists/all/DE.txt").read_text(), "2001:db8::/112\n")
            self.assertIn("allow 1.0.0.0/23;", (out / "nginx/allow/AU.conf").read_text())
            self.assertIn("1.0.0.0/23 AU;", (out / "nginx/geo-country.conf").read_text())
            self.assertIn('- "1.0.0.0/23"', (out / "traefik/AU.yml").read_text())
            self.assertIn("add geo-au-v4 1.0.0.0/23 -exist", (out / "ipset/AU.v4.ipset").read_text())
            self.assertIn("1.0.0.0/23", (out / "nft/AU.v4.nft").read_text())
            self.assertTrue((out / "ATTRIBUTION.txt").exists())
            m = json.loads((out / "manifest.json").read_text())
            self.assertEqual(m["countries"]["AU"]["v4_cidrs"], 1)
            self.assertEqual(len(m["source"]["sha256"]), 64)
            self.assertIn("DB-IP", m["attribution"])

    def test_checksums(self):
        import hashlib
        with tempfile.TemporaryDirectory() as t:
            out = Path(t) / "out"
            generate.main(["--input", str(write(t, THREE_COL)), "--out", str(out), "--min-countries", "1"])
            digest = hashlib.sha256((out / "traefik/AU.yml").read_bytes()).hexdigest()
            self.assertEqual((out / "traefik/AU.yml.sha256").read_text(), f"{digest}  AU.yml\n")
            sums = (out / "SHA256SUMS").read_text()
            self.assertIn(f"{digest}  traefik/AU.yml\n", sums)
            self.assertIn("  manifest.json\n", sums)
            self.assertNotIn(".sha256", sums)
            m = json.loads((out / "manifest.json").read_text())
            self.assertEqual(m["files"]["traefik/AU.yml"], digest)
            self.assertNotIn("manifest.json", m["files"])
            import subprocess
            r = subprocess.run(["sha256sum", "-c", "--quiet", "SHA256SUMS"], cwd=out, capture_output=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_min_countries_guard(self):
        with tempfile.TemporaryDirectory() as t:
            rc = generate.main(["--input", str(write(t, THREE_COL)), "--out", str(Path(t) / "o")])
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
