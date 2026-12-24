#!/usr/bin/env python3
"""An independent reader for the chain graph.

Written from the byte spec (spec/graph.md), not from the Rust implementation:
this is a conformance target, not a port. It rebuilds the index of a chain
with its own reader and compares it with the shipped vector, byte for byte in
the canonical form.

Usage: python3 verify_graph.py <dir-with-vectors>
"""
import json
import os
import sys

ENVELOPE = {
    "seq", "id", "prev", "sig", "row_hash", "prev_hash", "producer", "alg",
    "format", "genesis", "body",
}

VERSION = "graph-1"


def canonical(value):
    """The canonical form: compact, keys sorted by UTF-8 byte order, nulls kept."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return json.dumps(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonical(item) for item in value) + "]"
    if isinstance(value, dict):
        parts = [
            json.dumps(key, ensure_ascii=False) + ":" + canonical(item)
            for key, item in sorted(value.items(), key=lambda kv: kv[0].encode("utf-8"))
        ]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"cannot canonicalise {type(value).__name__}")


def payload_of(row):
    """What the row claims, without the envelope."""
    body = row.get("body")
    source = body if isinstance(body, dict) else row
    return {k: v for k, v in source.items() if k not in ENVELOPE}


def receipt_id(row):
    """The identity of the receipt: id for qmr1, row_hash for stone-v1."""
    return row.get("id") or row.get("row_hash")


class Graph:
    """A property graph: nodes with stable ids, edges with one receipt each."""

    def __init__(self):
        self.chain = None
        self.nodes = {}
        self.edges = []

    def node(self, node_id):
        if node_id not in self.nodes:
            self.nodes[node_id] = {"id": node_id, "kind": node_id.split(":")[0]}
        return node_id

    def edge(self, source, kind, target, receipt, props=None):
        self.node(source)
        self.node(target)
        props = {k: v for k, v in (props or {}).items() if v is not None}
        self.edges.append({
            "id": f"{receipt}#{kind}#{target}",
            "kind": kind,
            "source": source,
            "target": target,
            "receipt": receipt,
            "props": props,
        })

    def to_index(self):
        return {
            "version": VERSION,
            "chain": self.chain,
            "nodes": sorted(self.nodes.values(), key=lambda n: n["id"]),
            "edges": sorted(self.edges, key=lambda e: e["id"]),
        }


def build(rows):
    """The index of a chain: one edge per asserted fact (doc 39, model A)."""
    graph = Graph()
    graph.chain = "chain:" + receipt_id(rows[0])
    graph.node(graph.chain)
    for row in rows:
        body = payload_of(row)
        kind = body.get("kind", "")
        receipt = receipt_id(row)

        if kind in ("receipt.header", "stone.header"):
            subject = body.get("subject", {})
            sweep = "sweep:" + str(subject.get("sweep_id"))
            binary = "binary:" + str(subject.get("binary_id"))
            graph.edge(graph.chain, "declares", sweep, receipt, {
                "tool": subject.get("tool"),
                "tool_version": subject.get("tool_version"),
                "tier": body.get("tier"),
            })
            graph.edge(sweep, "scans", binary, receipt, {})
        elif kind == "result.function":
            function = f"fn:{body.get('binary_id')}@{body.get('address')}"
            graph.edge(graph.chain, "asserts", function, receipt, {
                "claim": body.get("claim", {}),
                "claim_digest": body.get("claim_digest"),
                "evidence": body.get("evidence", []),
                "blocker": body.get("blocker"),
                "extent": body.get("extent"),
            })
            for target in body.get("call_targets", []):
                graph.edge(function, "calls", f"fn:{body.get('binary_id')}@{target}", receipt, {})
            for field, relation in (
                ("graph_artifact_id", "produced_graph"),
                ("decompilation_artifact_id", "produced_decompilation"),
            ):
                if body.get(field):
                    graph.edge(function, relation, "artifact:" + body[field], receipt, {})
        elif kind == "result.blindspot":
            gap = f"gap:{body.get('binary_id')}:{body.get('gap')}"
            graph.edge(graph.chain, "blind_spot", gap, receipt, {
                "bytes": body.get("bytes"),
                "range_count": body.get("range_count"),
                "scope": body.get("scope"),
                "status": body.get("status"),
            })
            for entry in body.get("ranges", []):
                node = f"range:{body.get('binary_id')}:{entry.get('start')}-{entry.get('end')}"
                graph.edge(gap, "covers", node, receipt, {"bytes": entry.get("bytes")})
        elif kind == "receipt.verification":
            subject = body.get("subject", {})
            stable = subject.get("chain_id")
            # A row that names its subject by a label names nothing stable: the
            # graph does not invent an id for it.
            target = ("chain:" + stable) if stable else ("receipt:" + receipt)
            graph.edge(graph.chain, "verifies", target, receipt, {
                "verdicts": body.get("verdicts", {}),
                "dialect": subject.get("dialect"),
                "tip": subject.get("tip"),
            })
        else:
            graph.edge(graph.chain, kind or "unknown", "receipt:" + receipt, receipt, body)
    return graph


def main():
    if len(sys.argv) < 2:
        print("usage: verify_graph.py <dir-with-vectors>", file=sys.stderr)
        return 2
    vectors = sys.argv[1]

    with open(os.path.join(vectors, "qmr1.json"), encoding="utf-8") as handle:
        rows = json.load(handle)["rows"]
    index = build(rows).to_index()

    with open(os.path.join(vectors, "graph.json"), encoding="utf-8") as handle:
        shipped = json.load(handle)

    if canonical(index) != canonical(shipped):
        print("the index this reader builds is not the shipped vector", file=sys.stderr)
        print("built:   " + canonical(index)[:400], file=sys.stderr)
        print("shipped: " + canonical(shipped)[:400], file=sys.stderr)
        return 1

    # The other dialect, from the same reader.
    with open(os.path.join(vectors, "stone-v1.json"), encoding="utf-8") as handle:
        stone_rows = json.load(handle)["rows"]
    stone = build(stone_rows).to_index()
    print(
        "graph-1: the index of the qmr1 chain is reproduced byte for byte "
        f"({len(index['nodes'])} nodes, {len(index['edges'])} edges); "
        f"the stone chain indexes too ({len(stone['nodes'])} nodes, "
        f"{len(stone['edges'])} edges)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
