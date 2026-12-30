"""Save measurements and build a short data-driven summary."""
import json
from pathlib import Path


def save_json(data: dict, path: str = "results/measurements.json") -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _host_line(host: dict) -> str:
    missing = [key for key in ("ipv4", "subnet_mask", "default_gateway") if not host.get(key)]
    line = (f"Host: IPv4 {host.get('ipv4') or 'unknown'}, "
            f"mask {host.get('subnet_mask') or 'unknown'}, "
            f"gateway {host.get('default_gateway') or 'unknown'}"
            + (f" (interface {host['interface']})" if host.get("interface") else "") + ".")
    if missing:
        line += f" Could not determine: {', '.join(missing)}."
    return line


def _ping_line(result: dict) -> str:
    target = result.get("target", "?")
    rtts = result.get("rtt_ms") or []
    loss = result.get("packet_loss_pct")
    if rtts:
        return (f"Ping {target}: {len(rtts)} replies, RTT min/avg/max = "
                f"{result.get('rtt_min_ms')}/{result.get('rtt_avg_ms')}/"
                f"{result.get('rtt_max_ms')} ms, loss {loss}%.")
    reason = (result.get("error") or "").strip().splitlines()
    reason_text = f" ({reason[0]})" if reason else ""
    loss_text = f"loss {loss}%" if loss is not None else "loss unknown"
    return f"Ping {target}: no replies, {loss_text}{reason_text}."


def _traceroute_line(result: dict) -> str:
    target = result.get("target", "?")
    hops = result.get("hops") or []
    if not hops:
        reason = (result.get("error") or "").strip().splitlines()
        reason_text = f" ({reason[0]})" if reason else ""
        return f"Traceroute {target}: no hops parsed{reason_text}."
    timeouts = [hop["hop"] for hop in hops if hop.get("timeout")]
    last = hops[-1]
    line = f"Traceroute {target}: {len(hops)} hops, last hop {last.get('address') or '*'}"
    if last.get("rtt_ms"):
        line += f" at {last['rtt_ms'][0]} ms"
    line += "."
    if timeouts:
        line += f" No reply from hop(s) {', '.join(map(str, timeouts))}."
    return line


def _delay_line(delays: dict) -> str:
    nodal = delays.get("nodal_s")
    if nodal is None:
        return "Delay model: nodal delay not available."
    return (f"Delay model: d_proc {delays.get('processing_s')} s + d_queue "
            f"{delays.get('queueing_s')} s + d_trans {delays.get('transmission_s')} s + "
            f"d_prop {delays.get('propagation_s')} s = d_nodal {nodal:.4f} s "
            f"({nodal * 1000:.1f} ms).")


def summarize(data: dict) -> str:
    """Summarize host discovery, ping RTT/loss, traceroute and modelled delays.

    Uses only the values in data; failed or missing measurements are reported
    as such instead of being assumed successful.
    """
    lines = [_host_line(data.get("host") or {})]
    measurements = data.get("measurements") or {}
    pings = measurements.get("ping") or []
    trace = measurements.get("traceroute")
    if not pings and not trace:
        lines.append("Live probes were not run (use --run-probes).")
    lines.extend(_ping_line(result) for result in pings)
    if trace:
        lines.append(_traceroute_line(trace))
    lines.append(_delay_line(data.get("delay_models") or {}))
    return "\n".join(lines)
