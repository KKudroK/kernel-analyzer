"""Worker roles inferred from captured identities and owned socket objects.

This is role evidence, not executable authenticity or a record of past actions.
The input network document is analysis_pipeline's raw schema 1 (no payloads).
"""

from pathlib import PurePosixPath

INVENTORY_PATH = "components/inventory.json"
NETWORK_PATH = "components/network.json"
REPORT_PATH = "components/components.json"
ROLES = {
    "kubelet": "node_component",
    "kube-proxy": "node_component",
    "containerd": "container_runtime",
    "crio": "container_runtime",
    "containerd-shim-runc-v2": "runtime_helper",
}
# Defaults are positive hints only. Custom endpoints never count as conflicts.
# Kubernetes ports-and-protocols / node/kubelet-files; containerd config.toml(5);
# CRI-O crio.conf(5). Full paths, never substring matching or live path resolution.
TCP_PORTS = {"kubelet": 10250, "kube-proxy": 10256}
UNIX_PATHS = {
    "kubelet": {"/var/lib/kubelet/device-plugins/kubelet.sock"},
    "containerd": {"/run/containerd/containerd.sock", "/var/run/containerd/containerd.sock"},
    "crio": {"/run/crio/crio.sock", "/var/run/crio/crio.sock"},
}


def executable_name(process):
    exe = process.get("executable") or {}
    path = exe.get("path")
    if (exe.get("status") == "resolved" and exe.get("kind") == "filesystem"
            and isinstance(path, str) and path.startswith("/")):
        return PurePosixPath(path).name
    return None


def candidate_roles(process):
    names = {process.get("process_name"), executable_name(process)}
    return tuple(role for role in ROLES if role in names)


def source(path, pointer):
    return {"report_path": path, "json_pointer": pointer}


def evidence(code, value, *refs):
    return {"code": code, "value": value, "source_refs": list(refs)}


def same_instance(process, observed):
    identity = observed.get("identity_evidence") or {}
    try:
        return (
            type(process.get("host_pid")) is int and process["host_pid"] > 0
            and process["host_pid"] == observed.get("host_pid") == identity.get("host_pid")
            and type(process.get("start_boottime_ns")) is int
            and type(identity.get("start_boottime_ns")) is int
            and process["start_boottime_ns"] == identity["start_boottime_ns"]
            and int(process["task_address"], 16) == int(identity["task_address"], 16) != 0
        )
    except (KeyError, TypeError, ValueError):
        return False


def owns(socket, pid):
    try:
        if any(int(socket.get(field), 16) <= 0 for field in ("sk_address", "file_address")):
            return False
    except (TypeError, ValueError):
        return False
    return any(
        owner.get("pid") == pid
        and owner.get("file_address") == socket.get("file_address")
        and any(type(fd) is int and fd >= 0 for fd in owner.get("fds", []))
        for owner in socket.get("descriptors", [])
    )


def listener(role, socket):
    if socket.get("errors") or socket.get("state_number") != 10:
        return False
    if socket.get("protocol") == "tcp":
        return role in TCP_PORTS and (socket.get("local") or {}).get("port") == TCP_PORTS[role]
    return (socket.get("protocol") == "unix" and socket.get("socket_type") == 1
            and socket.get("name") in UNIX_PATHS.get(role, ()))


def identify_components(inventory, network=None):
    """Classify a node inventory without reading files or changing observations."""
    if inventory.get("schema_version") != 1:
        raise ValueError("Unsupported process inventory schema")
    capture = inventory["capture"]
    rows, owned, unjoined, partial_processes = [], {}, set(), set()
    network_status = "unavailable"
    if network is not None:
        if network.get("schema_version") != 1:
            raise ValueError("Unsupported raw network schema")
        other = network.get("input", {}).get("capture", {})
        matched = (all(capture.get(k) and capture[k] == other.get(k) for k in ("node", "boot_id", "sha256"))
                   and capture.get("sha256_verified") is True and other.get("sha256_verified") is True)
        network_status = network.get("status", "unavailable") if matched else "capture_mismatch"

    for index, process in enumerate(inventory["processes"]):
        roles = candidate_roles(process)
        if not roles:
            continue
        pid, prefix = process["host_pid"], f"/processes/{index}"
        process_ref = source(INVENTORY_PATH, prefix)
        exe_name = executable_name(process)
        missing, sockets = [], []
        network_ref = None
        observed = (network or {}).get("processes", {}).get(str(pid))
        if network_status == "capture_mismatch":
            missing.append(evidence("capture_mismatch", "Socket input identity differs",
                                    source(NETWORK_PATH, "/input/capture")))
        elif observed is None or network_status not in ("analyzed_in_supported_scope", "partial"):
            missing.append(evidence("network_unavailable", "No socket observation for this process"))
        elif not same_instance(process, observed):
            missing.append(evidence("process_instance_mismatch", "PID, start time or task reference differs/is missing",
                                    process_ref, source(NETWORK_PATH, f"/processes/{pid}/identity_evidence")))
        elif observed.get("status") not in ("analyzed", "partial"):
            missing.append(evidence("network_unavailable", observed.get("status")))
        else:
            network_ref = source(NETWORK_PATH, f"/processes/{pid}")
            sockets = [(s, source(NETWORK_PATH, f"/processes/{pid}/network/{i}"))
                       for i, s in enumerate(observed.get("network", [])) if owns(s, pid)]
            owned[pid] = sockets
            if len(sockets) != len(observed.get("network", [])):
                missing.append(evidence("socket_owner_unverified", "Some socket references lack a verified owning FD",
                                        source(NETWORK_PATH, f"/processes/{pid}/network")))
        if missing:
            unjoined.add(pid)
        if network_ref and (observed.get("status") == "partial" or observed.get("errors")):
            partial_processes.add(pid)
            missing.append(evidence("network_partial", {
                "status": observed.get("status"), "errors": observed.get("errors", [])}, network_ref))

        for role in roles:
            supporting, conflicting, unavailable = [], [], list(missing)
            if process.get("process_name") == role:
                supporting.append(evidence("comm_match", role, source(INVENTORY_PATH, prefix + "/process_name")))
            if exe_name == role:
                supporting.append(evidence("executable_match", process["executable"]["path"],
                                           source(INVENTORY_PATH, prefix + "/executable")))
            elif exe_name is None:
                unavailable.append(evidence("executable_unavailable", process.get("executable"), process_ref))
            else:
                conflicting.append(evidence("executable_name_conflict", process["executable"]["path"], process_ref))
            if process.get("process_name") in ROLES and process["process_name"] != role:
                conflicting.append(evidence("comm_role_conflict", process["process_name"], process_ref))
            listeners = [(s, ref) for s, ref in sockets if listener(role, s)]
            for s, ref in listeners:
                supporting.append(evidence("owned_listener", s.get("name") or s.get("local"), ref))
            if not listeners:
                unavailable.append(evidence("role_socket_not_observed", "No supported owned listener in observed scope"))
            classification = ("conflicting" if conflicting else "supported" if exe_name == role and listeners
                              else "candidate")
            rows.append({
                "host_pid": pid, "role": role, "category": ROLES[role], "classification": classification,
                "comm": process.get("process_name"), "executable": (process.get("executable") or {}).get("path"),
                "process_instance": {"input_sha256": capture.get("sha256"), "node": capture.get("node"),
                                     "boot_id": capture.get("boot_id"),
                                     **{k: process.get(k) for k in ("host_pid", "start_boottime_ns", "task_address")}},
                "observed_identity": process, "kubernetes_context": "unknown",
                "supporting_evidence": supporting, "conflicting_evidence": conflicting,
                "missing_evidence": unavailable, "source_refs": [process_ref, *([network_ref] if network_ref else [])],
                "observed_sockets": [{**{k: s.get(k) for k in (
                    "protocol", "state", "state_number", "local", "remote", "name", "sk_address",
                    "net_namespace_inum", "descriptors", "errors")}, "source_refs": [ref]} for s, ref in sockets],
            })

    # A UNIX path or peer PID credential is not a connection. Require both owned
    # objects, reciprocal pointers and independently matched process instances.
    runtimes = {r["host_pid"]: r for r in rows
                if r["category"] == "container_runtime" and r["classification"] != "conflicting"}
    for kubelet in (r for r in rows if r["role"] == "kubelet" and r["classification"] == "supported"):
        for client, client_ref in owned.get(kubelet["host_pid"], []):
            if client.get("protocol") != "unix" or client.get("errors"):
                continue
            for peer in client.get("peers", []):
                if peer.get("method") != "unix_peer_pointer" or peer.get("reciprocal") is not True:
                    continue
                for owner in peer.get("owners", []):
                    runtime = runtimes.get(owner.get("pid"))
                    if runtime is None:
                        continue
                    for server, server_ref in owned.get(runtime["host_pid"], []):
                        if (server.get("protocol") == "unix" and not server.get("errors")
                                and server.get("sk_address") == peer.get("sk_address") == client.get("peer_sk_address")
                                and server.get("peer_sk_address") == client.get("sk_address")
                                and owner.get("file_address") == server.get("file_address")):
                            runtime["kubernetes_context"] = "kubelet_peer_observed"
                            runtime["supporting_evidence"].append(evidence(
                                "kubelet_peer", {"kubelet_pid": kubelet["host_pid"], "runtime_pid": runtime["host_pid"]},
                                client_ref, server_ref, *kubelet["source_refs"], *runtime["source_refs"]))

    complete_network = not rows or (
        network_status == "analyzed_in_supported_scope" and not unjoined and not partial_processes)
    return {
        "schema_version": 1, "rule_version": 1,
        "status": "complete" if inventory["status"] == "complete" and complete_network else "partial",
        "capture": capture,
        "scope": "Worker role evidence; no binary authenticity, past-action or cluster-wide absence claim",
        "coverage": {"inventory_status": inventory["status"], "network_status": network_status,
                     "tasks_walked": inventory.get("tasks_walked"), "task_list_closed": inventory.get("task_list_closed"),
                     "processes_observed": len(inventory["processes"]), "candidate_processes": len({r["host_pid"] for r in rows}),
                     "unjoined_processes": sorted(unjoined),
                     "partial_network_processes": sorted(partial_processes),
                     "inventory_errors": inventory.get("errors", []), "network_errors": (network or {}).get("errors", [])},
        "records": sorted(rows, key=lambda r: (r["host_pid"], r["role"])),
    }


def analyze_components(case_dir, symbols, output_dir, *, expected_capture):
    """Save node inventory first, retaining it even if socket decoding fails.

    The common CLI verifies the original inputs again after this returns.
    """
    import json
    from pathlib import Path

    from .common.capture import require
    from .common.output import write_text_new
    from .relations.analysis_pipeline import analyze_dump as network_dump
    from .relations.process_inventory import analyze_dump as inventory_dump

    root = Path(output_dir)
    inventory = inventory_dump(case_dir, symbols, cache_dir=root / "cache")
    require(all(expected_capture.get(key) and expected_capture[key] == inventory["capture"].get(key)
                for key in ("node", "boot_id", "sha256")),
            "Component inventory capture differs from the verified input or lacks node/boot identity")

    def save(relative, value):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        write_text_new(path, json.dumps(value, ensure_ascii=False, indent=2) + "\n")

    save(INVENTORY_PATH, inventory)
    pids = sorted({p["host_pid"] for p in inventory["processes"] if candidate_roles(p)})
    network, error = None, None
    if pids:
        try:
            network = network_dump(
                inventory["input"]["path"], symbols, pids=pids, cache_dir=root / "cache",
                feature="network", depth=0, max_processes=len(pids), conntrack=False, contents=False,
            )
            save(NETWORK_PATH, network)
        except Exception as exc:  # noqa: BLE001 -- isolate optional decoder failures and keep identities
            error = {"code": "component_network_failed", "message": str(exc)}
    report = identify_components(inventory, network)
    if error:
        report["status"] = "partial"
        report["coverage"].update(network_status="failed", network_errors=[error])
    report["errors"] = inventory.get("errors", []) + ([error] if error else [])
    save(REPORT_PATH, report)
    return report
