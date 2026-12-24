# The graph contract

The chain graph: what an index over a receipt chain is, in bytes. This file is
the interface. The crate is one implementation of it, and the vector in
`vectors/graph.json` is how a second implementation is checked.

Rule 2.2 of doc 33 asks for a receipt to be an edge in a live graph, not a row
in a file. The shape is settled by measurement (doc 39): **one edge is one
asserted fact, and every edge cites the receipt that backs it** (model A).

## The index document

```
{
  "version": "graph-1",
  "chain": "chain:<the first receipt id>",
  "nodes": [ { "id": "...", "kind": "..." } ],
  "edges": [ {
    "id": "<receipt>#<relation>#<target>",
    "kind": "<relation>",
    "source": "<node id>",
    "target": "<node id>",
    "receipt": "<receipt id>",
    "props": { ... }
  } ]
}
```

The document is written in the canonical form of `spec/canonical-json.md`: no
whitespace, keys sorted by UTF-8 byte order, nulls kept.

- **version** - `graph-1`. A reader that does not know the version refuses the
  index: `E_INDEX_VERSION`.
- **chain** - the chain's own id. A chain is named by its first receipt, so the
  id is stable as the chain grows.
- **nodes** - sorted by `id`.
- **edges** - sorted by `id`.

## The nodes

A node is a thing, named by a stable identifier the rows already carry. The
kind is the part of the id before the first colon.

| node | id |
|---|---|
| the chain | `chain:<the first receipt id>` |
| the sweep | `sweep:<sweep_id>` |
| the binary | `binary:<binary_id>` |
| a function | `fn:<binary_id>@<address>` |
| an artifact | `artifact:<artifact id>` |
| a blind spot | `gap:<binary_id>:<gap>` |
| an unexplored range | `range:<binary_id>:<start>-<end>` |
| a receipt that names nothing | `receipt:<receipt id>` |

## The edges

One relation per asserted fact. The relation is the edge's `kind`.

| row kind | edges |
|---|---|
| `receipt.header`, `stone.header` | `chain --declares--> sweep`, `sweep --scans--> binary` |
| `result.function` | `chain --asserts--> fn`, `fn --calls--> fn` per call target, `fn --produced_graph--> artifact`, `fn --produced_decompilation--> artifact` |
| `result.blindspot` | `chain --blind_spot--> gap`, `gap --covers--> range` per range |
| `receipt.verification` | `chain --verifies--> chain` |
| anything else | `chain --<kind>--> receipt:<id>` - the fallback |

The chain's own links (`prev` to `id`) are **not** edges: they are the
evidence trail, and copying them would make the index a second chain.

## The properties

The facts the edge asserts, minus the envelope. The envelope is the chain
metadata, not the claim: `seq`, `id`, `prev`, `sig`, `row_hash`,
`prev_hash`, `producer`, `alg`, `format`, `genesis`, `body`.

A property that is null is not a property, so it is not written. A property
that the chain does not carry is a fault: every property must appear in the
payload of the receipt that backs the edge, at any depth.

## The payload, per dialect

The graph is over the rows, not over one dialect. A `qmr1` row carries its
payload under `body` and is identified by `id`; a `stone-v1` row carries its
payload flat and is identified by `row_hash`. The same code reads both.

## The fallback, and the rows that name nothing

A row of an unknown kind still gets an edge - a receipt is never a silence.
But it names no stable identifier, so its target is the fallback node
`receipt:<id>`, and the receipt is listed by `unaddressed()`.

A verification row names its subject by `subject.chain_id` when it can. When
it carries only a label - `subject.chain`, a path or a name - the graph does
**not** invent an id for it: the edge points at the fallback node and the
receipt is listed by `unaddressed()`. Rule 2.2 asks for a stable identifier;
a label is not one, and saying so out loud is the honest answer.

## The rules the index must satisfy

1. every edge cites a receipt that is in the chain
2. every receipt in the chain is reachable: some edge cites it
3. the edge ids are unique
4. both endpoints of every edge are nodes
5. no edge carries a fact the chain does not carry

## The codes

| code | what it means |
|---|---|
| `E_EMPTY_CHAIN` | there are no rows to index |
| `E_ROW_NO_IDENTITY` | a row carries neither `id` nor `row_hash`: it cannot be cited |
| `E_INDEX_VERSION` | the index names a version this crate does not read |
| `E_INDEX_SHAPE` | the index is not a document: it has no chain, no nodes or no edges |
| `E_INDEX_NODE` | a node has no id |
| `E_INDEX_EDGE` | an edge is missing a field it must carry |

## What this does not settle

- **Where the index lives**: beside the chain, or in the substrate store. The
  layer builds it, checks it and hands it over; who hosts it is the fleet
  question doc 33 §5 leaves open.
- **The pattern vocabulary**: what pincher and lever-runner would query. The
  graph is queryable by pattern; the patterns are not written down here.
- **Whether a graph is a thing the fleet stores, or a view every consumer
  derives.** The index is derived, serialisable, and checkable against its
  chain, so both are possible.
