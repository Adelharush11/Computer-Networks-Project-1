# NetMindLab - Exercise 1

Group **NML-G088**.

Python Network Explorer, Wireshark packet analysis, and the GenAI reflection for Exercise 1.

## Files

- `main.py` — entry point. Checks `--group`, optionally runs the probes, builds the delay model, and writes `results/measurements.json`.
- `network_explorer/__init__.py` — package marker.
- `network_explorer/discovery.py` — the host's own IPv4 address, subnet mask, default gateway and interface. No packets are sent.
- `network_explorer/probes.py` — ping and traceroute for `example.com` and `1.1.1.1` only, and parsers for macOS, Linux and Windows output.
- `network_explorer/performance.py` — transmission delay, propagation delay and nodal delay.
- `network_explorer/report.py` — saves the JSON file and builds the text summary from the measured values.
- `tests/test_baseline.py` — delay formulas, a rejected target, JSON output, and the reflection file schema.
- `tests/test_parsing.py` — ping, traceroute, host discovery and summary, using fixed sample output so no network is required.
- `tests/test_performance.py` — nodal delay: the sum of the four components, all zeros, and a negative component.
- `results/measurements.json` — the saved run for group NML-G088.
- `results/genai_reflection.json` — two claims checked against the capture.
- `capture.pcapng` — the Wireshark capture.
- `packets.csv` — the same frames exported as CSV.

## Requirements

- Python 3.10 or newer. Standard library only; nothing to install.
- Run the commands below from this directory.
- On Windows use `python`. On macOS, use `python3` if `python` is not available.
- Wireshark is needed only to open `capture.pcapng`. The unit tests do not need Wireshark or a network connection.

## Check the tests

```powershell
python -m unittest discover -s tests -v
```

All 28 tests should pass. They do not modify `results/measurements.json`.

They cover transmission, propagation and nodal delay (including invalid and negative input), macOS and Windows ping output (success, total loss, partial loss, malformed text, a missing `ping` command and a timeout), traceroute and tracert output including a hop with no reply, host discovery from `ifconfig`, `route` and `ipconfig`, the summary for both a successful run and a failed measurement, rejection of any target other than `example.com` and `1.1.1.1`, rejection of a ping count above 4, and the field names in `results/genai_reflection.json`.

## Submitted measurements

`results/measurements.json` is the output of one run with `--run-probes` on macOS. Read this file before running `main.py`. Every run of `main.py` overwrites it, and a run without `--run-probes` clears `ping` and `traceroute`. Copy the file aside if you want to keep this run and also execute the program.

| Field | Value |
| --- | --- |
| Host | 172.20.10.4, mask 255.255.255.240, gateway 172.20.10.1, interface en0 |
| Ping example.com | 4 replies, min/avg/max 20.29 / 26.44 / 35.403 ms, 0% loss |
| Ping 1.1.1.1 | 4 replies, min/avg/max 17.334 / 25.387 / 31.463 ms, 0% loss |
| Traceroute example.com | 12 hops, last hop 104.20.23.154, no reply from hop 2 |
| nodal_s | 0.0032 s (3.2 ms) |

`summary` repeats these figures. Each value in `rtt_ms` also appears as a `time=` line in that measurement's `raw_output`.

The nodal delay does not depend on the live run:

- transmission delay = 12000 / 10000000 = 0.0012 s
- propagation delay = 100000 / 200000000 = 0.0005 s
- nodal delay = 0.0005 + 0.0010 + 0.0012 + 0.0005 = 0.0032 s

## Run the program

Local discovery and the delay model only:

```powershell
python main.py --group NML-G088
```

Bounded live diagnostics. Internet is required. Only `example.com` and `1.1.1.1` are contacted, with at most 4 pings and 12 traceroute hops:

```powershell
python main.py --group NML-G088 --run-probes
```

The program writes `results/measurements.json` and prints `summary`. RTT values and the traceroute path follow the network where the command runs. `nodal_s` stays 0.0032.

Any other target is rejected before a packet is sent:

```powershell
python -c "from network_explorer.probes import ping; ping('192.168.1.1')"
```

That call raises `ValueError`.

## Wireshark

Open `capture.pcapng`. `packets.csv` is the same capture exported to CSV.

- Frame 9: ICMP echo to 172.20.10.1, Ethernet destination `2a:d5:b1:e2:a0:64`.
- Frame 24: the only HTTP GET in the capture, with the same Ethernet destination.
- Frame 47: ARP for the same MAC.

Useful display filters:

```
icmp
http.request.method == "GET"
arp
eth.addr == 2a:d5:b1:e2:a0:64
```

Cross-check with `measurements.json`: the default gateway is 172.20.10.1 and the mask is 255.255.255.240, so the local subnet is 172.20.10.0/28. A destination outside that subnet is forwarded by the gateway, and the Ethernet destination is the gateway's MAC.

## GenAI reflection

`results/genai_reflection.json` keeps the template field names: `schema_version` 1.0, `exercise_id` NET-EX1-2026, two claims.

- C1 is Accept. The Ethernet destination in frame 24 is the gateway MAC from frames 9 and 47.
- C2 is Reject. The User-Agent in frame 24 is curl, so the claim that another process sent the GET does not match the capture.
