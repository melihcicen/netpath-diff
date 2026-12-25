# netpath-diff

Small CLI that saves a snapshot of the routing table, interface MTUs and split-DNS resolvers (macOS and Linux) and diffs it against a later one. No dependencies.

Meant for the "it worked an hour ago" cases: a VPN that stopped split-tunneling, a default gateway that changed, an MTU that silently drops large packets.

## Usage

Capture a clean baseline snapshot:

```bash
python3 -m netpath_diff.cli snapshot --out baseline.json
```

Compare two snapshots after connecting to a VPN or changing interfaces:

```bash
python3 -m netpath_diff.cli diff baseline.json current.json
```

Exits `1` when routing or DNS drift is detected.

## Tests

```bash
python3 -m unittest discover -s tests -v
```
