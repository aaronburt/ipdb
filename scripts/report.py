#!/usr/bin/env python3
import csv
import ipaddress
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate


def notice(title, lines):
    print(f"::notice title={title}::" + "%0A".join(line.replace("%", "%25") for line in lines))


def ranges_in(path):
    return [ipaddress.ip_network(x.split('"')[1]) for x in path.read_text().splitlines() if x.startswith("          - ")]


def describe(name, nets):
    total = sum(n.num_addresses for n in nets)
    mean = sum(i * n.num_addresses for i, n in enumerate(nets, 1)) / total
    return f"{name}: {len(nets)} ranges, {total} addresses, mean match after {mean:.0f}"


def main(out: Path, asn_path: Path):
    config = generate.load_providers(generate.PROVIDERS_FILE)
    for cc, providers in config.items():
        lines = [describe(f"{cc}.v4", ranges_in(out / f"traefik/{cc}.v4.yml"))]
        for slug in [*providers, generate.COMBINED]:
            lines.append(describe(slug, ranges_in(out / f"traefik/providers/{cc}/{slug}.v4.yml")))
        notice(f"{cc} list sizes", lines)

        country = generate.merge(
            (int(n.network_address), int(n.broadcast_address)) for n in ranges_in(out / f"traefik/{cc}.v4.yml")
        )
        rows = []
        names = {}
        with generate.open_text(asn_path) as fh:
            for row in csv.reader(fh):
                if ":" in row[0]:
                    continue
                asn = int(row[2])
                names[asn] = row[3]
                rows.append((int(ipaddress.ip_address(row[0])), int(ipaddress.ip_address(row[1])), asn))
        rows.sort()
        counts = Counter()
        i = 0
        for start, end, asn in rows:
            while i < len(country) and country[i][1] < start:
                i += 1
            j = i
            while j < len(country) and country[j][0] <= end:
                counts[asn] += min(end, country[j][1]) - max(start, country[j][0]) + 1
                j += 1
        listed = {a: slug for slug, asns in providers.items() for a in asns}
        notice(f"{cc} configured AS numbers", [
            f"{slug} AS{a} {names.get(a, '(not in data)')}: {counts[a]}" for a, slug in listed.items()
        ])
        total = sum(counts.values())
        unlisted = [(a, n) for a, n in counts.most_common() if a not in listed]
        notice(f"{cc} largest networks not listed", [
            f"AS{a} {names[a]}: {n} ({100 * n / total:.1f}%)" for a, n in unlisted[:60]
        ])


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
