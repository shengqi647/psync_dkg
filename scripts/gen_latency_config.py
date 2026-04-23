#!/usr/bin/env python3
import argparse
import csv
import math
from pathlib import Path


REGIONS = [
    "Canada",
    "Ireland",
    "N. California",
    "N. Virginia",
    "Oregon",
    "Ohio",
    "Singapore",
    "Tokyo",
]


ALIASES = {
    "canada": "Canada",
    "ca-central-1": "Canada",
    "ireland": "Ireland",
    "eu-west-1": "Ireland",
    "n. california": "N. California",
    "n california": "N. California",
    "north california": "N. California",
    "n-california": "N. California",
    "us-west-1": "N. California",
    "n. virginia": "N. Virginia",
    "n virginia": "N. Virginia",
    "north virginia": "N. Virginia",
    "n-virginia": "N. Virginia",
    "us-east-1": "N. Virginia",
    "oregon": "Oregon",
    "us-west-2": "Oregon",
    "ohio": "Ohio",
    "us-east-2": "Ohio",
    "singapore": "Singapore",
    "ap-southeast-1": "Singapore",
    "tokyo": "Tokyo",
    "ap-northeast-1": "Tokyo",
}


def canonical_region(name: str) -> str:
    key = " ".join(name.strip().lower().split())
    if key not in ALIASES:
        raise ValueError(f"unknown region '{name}'")
    return ALIASES[key]


def parse_latency_ms(value: str) -> int:
    ms = float(value.strip().removesuffix("ms"))
    if ms < 0:
        raise ValueError(f"latency must be non-negative, got {value}")
    return int(math.floor(ms + 0.5))


def parse_edge_list(path: Path):
    region_latencies = {region: {} for region in REGIONS}
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        for row in reader:
            if not row:
                continue
            if row[0].strip().startswith("#"):
                continue
            if len(row) != 3:
                raise ValueError("edge-list rows must have exactly 3 columns: src,dst,latency_ms")
            src = canonical_region(row[0])
            dst = canonical_region(row[1])
            region_latencies[src][dst] = parse_latency_ms(row[2])
    return region_latencies


def parse_matrix(path: Path):
    region_latencies = {region: {} for region in REGIONS}
    with path.open("r", encoding="utf-8", newline="") as f:
        rows = [row for row in csv.reader(f) if row and not row[0].strip().startswith("#")]

    if not rows:
        raise ValueError("matrix file is empty")

    header = rows[0]
    if len(header) != len(REGIONS) + 1:
        raise ValueError("matrix header must contain 8 destination regions plus the leading label column")

    destinations = [canonical_region(cell) for cell in header[1:]]
    if sorted(destinations) != sorted(REGIONS):
        raise ValueError(f"matrix header must contain exactly these regions: {REGIONS}")

    seen_sources = set()
    for row in rows[1:]:
        if len(row) != len(REGIONS) + 1:
            raise ValueError("matrix rows must contain 8 latency values")
        src = canonical_region(row[0])
        if src in seen_sources:
            raise ValueError(f"duplicate matrix row for {src}")
        seen_sources.add(src)
        for dst, value in zip(destinations, row[1:]):
            region_latencies[src][dst] = parse_latency_ms(value)

    if seen_sources != set(REGIONS):
        missing = sorted(set(REGIONS) - seen_sources)
        raise ValueError(f"matrix is missing rows for {missing}")
    return region_latencies


def load_region_latencies(path: Path):
    with path.open("r", encoding="utf-8", newline="") as f:
        first_meaningful = None
        for raw_line in f:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            first_meaningful = stripped
            break

    if first_meaningful is None:
        raise ValueError("raw latency file is empty")

    region_latencies = parse_edge_list(path) if first_meaningful.count(",") == 2 else parse_matrix(path)

    for src in REGIONS:
        region_latencies[src].setdefault(src, 0)
        missing = [dst for dst in REGIONS if dst not in region_latencies[src]]
        if missing:
            raise ValueError(f"missing latencies from {src} to {missing}")

    return region_latencies


def assign_regions(num_nodes: int):
    return {node_id: REGIONS[node_id % len(REGIONS)] for node_id in range(num_nodes)}


def write_yaml(output_path: Path, node_regions, region_latencies):
    with output_path.open("w", encoding="utf-8") as f:
        f.write("default_latency_ms: 0\n\n")
        f.write("node_regions:\n")
        for node_id in sorted(node_regions):
            f.write(f"  {node_id}: {node_regions[node_id]}\n")
        f.write("\nregion_latencies_ms:\n")
        for src in REGIONS:
            f.write(f"  {src}:\n")
            for dst in REGIONS:
                f.write(f"    {dst}: {region_latencies[src][dst]}\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-file", required=True)
    parser.add_argument("--num-nodes", type=int, required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    if args.num_nodes <= 0:
        raise SystemExit("--num-nodes must be positive")

    raw_file = Path(args.raw_file)
    output = Path(args.output)

    region_latencies = load_region_latencies(raw_file)
    node_regions = assign_regions(args.num_nodes)

    output.parent.mkdir(parents=True, exist_ok=True)
    write_yaml(output, node_regions, region_latencies)


if __name__ == "__main__":
    main()
