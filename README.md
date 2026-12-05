# cgtool 0.5.0 — Linux Forensic Observatory

Standard-library-only Linux diagnostics CLI for Cybernetic Garden. Python 3.9+; GPLv3. No daemon or network service required.

## Usage

```bash
python3 main.py --help
python3 main.py dashboard --watch --interval 3
python3 main.py cpu --json
python3 main.py thermal --watch --interval 5
python3 main.py block --watch --interval 2
python3 main.py cgroups --limit 30 --json
python3 main.py security
python3 main.py namespaces --limit 100
python3 main.py interrupts
python3 main.py kernel
python3 main.py virt
python3 main.py doctor
```

Existing commands remain: version, system, net, proc, disk, entropy, mounts, sockets, memory, process, inodes, network, snapshot, diff, health, watch-health. Use each command's `--help` for options.

```bash
python3 main.py snapshot --output before.json --quiet
python3 main.py snapshot --output after.json --quiet
python3 main.py diff before.json after.json --json
python3 main.py health --fail-on-warning
python3 main.py watch-health --json --count 5 --interval 5
```

Watch JSON is newline-delimited. Snapshot schema v1 remains readable; new snapshots include boot identity. Numeric comparisons match interface and mount names; additions/removals are not reported. Reset detection covers interface counters and PSI totals, not all kernel counters. Rates for gauges represent change per second, not throughput.

CPU busy excludes idle and iowait; steal is reported separately. Block throughput uses 512-byte accounting sectors; await is mean read/write completion time and busy is an approximation, especially on parallel devices. Do not sum partitions with their parent devices. Thermal readings may be absent or duplicated; guests usually cannot see host sensors. Cgroups requires unified v2 at the standard mount path. Namespace inventory is permission-limited. Security and virtualization outputs are indicators, not compliance or definitive detection. Dashboard is intentionally lightweight and does not query every subsystem. NO_COLOR disables its ANSI color.

Run unprivileged by default; some procfs/sysfs data requires additional permissions. Snapshots and process reports can contain sensitive system details. Filesystem inventory still materializes all rows before sorting; mount queries may block on unavailable remote filesystems. Text nested reports truncate lists after 20 entries; JSON preserves collected entries. Process identity checks reduce but cannot eliminate races. Missing data is not proof of good health.

## Tests

`python3 -m unittest -v test_cgtool.py`
