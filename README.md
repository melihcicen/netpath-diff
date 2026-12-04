# netpath-diff

Deterministic zero-dependency CLI for capturing and diffing host routing tables, interface MTUs, and split-DNS resolver states (`macOS` & `Linux`).

Built to diagnose silent network regressions—VPN split-tunnel leaks, unexpected default gateway switches, and MTU blackholes—without guessing between terminal sessions.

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
