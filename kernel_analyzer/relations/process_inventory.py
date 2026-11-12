"""Bounded node process inventory and executable references, without role rules."""

from pathlib import Path

from kernel_analyzer.common.capture import DumpCase, EvidenceError, require
from kernel_analyzer.common.linux import LinuxBackend
from kernel_analyzer.relations.process_identity import analyze_dump as identities


def executable_reference(backend, task):
    result = {"path": None, "status": "unavailable", "kind": "filesystem", "evidence": {}}
    try:
        result["evidence"]["mm"] = backend.evidence(task.mm)
        if not int(task.mm):
            result["status"] = "no_mm"
            return result
        mm = task.mm.dereference()
        result["evidence"]["exe_file"] = backend.evidence(mm.exe_file)
        if not int(mm.exe_file):
            result["status"] = "no_exe_file"
            return result
        file = mm.exe_file.dereference()
        result["file_address"] = hex(int(mm.exe_file))
        result["evidence"]["f_path"] = backend.evidence(file.f_path)
        result.update(backend.resolve_path(task, file.f_path))
        result["dentry_address"] = hex(int(file.f_path.dentry))
        if file.has_member("f_inode"):
            result["inode_address"] = hex(int(file.f_inode))
            result["evidence"]["f_inode"] = backend.evidence(file.f_inode)
        for component in result.get("components_leaf_first", []):
            raw = bytes.fromhex(component["raw_hex"])
            component["evidence"] = backend.evidence_at(int(component["name_address"], 16), len(raw))
    except backend.errors as exc:
        result.update(status="unavailable", error=str(exc))
    return result


def enrich_process(backend, process):
    task = backend.obj("task_struct", int(process["task_address"], 16))
    require(int(task.pid) == int(task.tgid) == process["host_pid"], "Process identity changed between decoders")
    start_field = process["identity_evidence"].get("start_boottime_field")
    if start_field and process.get("start_boottime_ns") is not None:
        require(int(getattr(task, start_field)) == process["start_boottime_ns"], "Process start time differs")
    else:
        raise EvidenceError("No process start time for independent executable identity check")
    process["executable"] = executable_reference(backend, task)
    for name in ("pid", "tgid", "comm", start_field):
        process["field_evidence"][name] = backend.evidence(getattr(task, name))
    if int(task.nsproxy):
        nsproxy = task.nsproxy.dereference()
        for name, field in (("net", "net_ns"), ("mnt", "mnt_ns")):
            try:
                ptr = getattr(nsproxy, field)
                process["field_evidence"][field] = backend.evidence(ptr)
                ns = ptr.dereference().ns.inum
                process["namespaces"][name] = int(ns)
                process["field_evidence"][name + "_ns_inum"] = backend.evidence(ns)
            except backend.errors as exc:
                process["errors"].append({"field": name + "_namespace", "error": str(exc)})


def analyze_dump(case_dir, symbols, cache_dir=None, max_tasks=1_000_000):
    """Read every reachable leader; optional fields keep explicit missing states.

    Unlike Pod-scoped analysis, no PodDump manifest or target PID is necessary.
    The caller remains responsible for post-analysis input hash verification.
    """
    require(type(max_tasks) is int and max_tasks > 0, "max_tasks must be positive")
    with DumpCase(Path(case_dir)) as case:
        raw = identities(case.image, symbols, pids=None, cache_dir=cache_dir, max_tasks=max_tasks)
        processes = []
        for row, detail in zip(raw["records"], raw["evidence"]):
            processes.append({
                **row, "task_address": detail["task_address"], "start_boottime_ns": detail.get("start_boottime_ns"),
                "identity_evidence": detail, "field_evidence": {}, "errors": [],
                "namespaces": {"pid": row.get("pid_namespace_inum"), "net": None, "mnt": None},
                "executable": {"path": None, "status": "unavailable", "kind": "filesystem"},
            })
        errors, backend = list(raw["errors"]), None
        try:
            backend = LinuxBackend(case, Path(symbols), Path(cache_dir) if cache_dir else None)
            for process in processes:
                try:
                    enrich_process(backend, process)
                except backend.errors as exc:
                    process["errors"].append({"field": "executable_identity", "error": str(exc)})
        except (EvidenceError, OSError, KeyError, ValueError, TypeError, AttributeError) as exc:
            errors.append({"field": "executable_decoder", "error": str(exc)})
        finally:
            if backend is not None:
                backend.close()
        source = case.manifest.get("source", {})
        partial = (raw["status"] != "complete" or errors or any(
            p["errors"] or p["executable"]["status"] not in ("resolved", "no_mm", "no_exe_file") for p in processes))
        return {
            "schema_version": 1, "status": "partial" if partial else "complete",
            "capture": {"node": source.get("node"), "boot_id": source.get("boot_id"),
                        "sha256": case.manifest["lime_sha256"], "sha256_verified": True,
                        "ranges_sha256": case.manifest["ranges_sha256"], "atomic": False},
            "scope": raw["scope"], "task_list_closed": raw["task_list_closed"], "tasks_walked": raw["tasks_walked"],
            "processes": processes, "errors": errors, "input": raw["input"], "kernel": raw["kernel"],
        }
