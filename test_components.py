"""Role decisions use owned kernel objects, never names or remote ports alone."""

import unittest
from copy import deepcopy

CAPTURE = {"node": "worker", "boot_id": "boot-a", "sha256": "a" * 64, "sha256_verified": True}

def process(pid=100, name="kubelet", executable="/usr/bin/kubelet"):
    return {
        "host_pid": pid, "host_ppid": 1, "process_name": name, "task_address": hex(0xFFFF80000000 + pid * 4096),
        "start_boottime_ns": pid * 1000000, "cgroup": ["/system.slice/kubelet.service"],
        "identity_evidence": {"field_status": {"process_name": "read"}, "errors": []},
        "executable": {"path": executable, "status": "resolved" if executable else "unavailable",
                       "kind": "filesystem"},
        "namespaces": {"net": 55}, "errors": [],
    }

def inventory(*rows, status="complete"):
    return {"schema_version": 1, "status": status, "capture": deepcopy(CAPTURE),
            "processes": list(rows), "tasks_walked": len(rows), "task_list_closed": status == "complete",
            "scope": "reachable process leaders", "errors": [], "input": {"path": "/capture/memory.lime"}}

def socket(pid=100, *, protocol="tcp", port=10250, name=None, state=10, sk="0x1000"):
    return {"protocol": protocol, "state_number": state, "state": "LISTEN" if state == 10 else "ESTABLISHED",
            "socket_type": 1, "local": {"address": "0.0.0.0", "port": port},
            "remote": {"address": "10.0.0.1", "port": 6443}, "name": name,
            "sk_address": sk, "file_address": "0xf" + sk[2:], "errors": [],
            "descriptors": [{"pid": pid, "fds": [8], "file_address": "0xf" + sk[2:]}], "peers": []}

def network(*observations):
    return {"schema_version": 1, "status": "analyzed_in_supported_scope",
            "input": {"capture": deepcopy(CAPTURE)}, "scope": {}, "errors": [],
            "processes": {str(p["host_pid"]): {
                "host_pid": p["host_pid"], "process_name": p["process_name"], "status": "analyzed",
                "identity_evidence": {key: p[key] for key in ("host_pid", "task_address", "start_boottime_ns")},
                "network": sockets, "errors": [],
            } for p, sockets in observations}}

def identify(inv, net=None):
    from kernel_analyzer.components import identify_components

    return identify_components(inv, net)


class ComponentRulesTests(unittest.TestCase):
    def test_name_alone_retains_candidate_and_missing_evidence(self):
        result = identify(inventory(process(executable=None)))
        row = result["records"][0]
        assert row["role"] == "kubelet" and row["classification"] == "candidate"
        assert {e["code"] for e in row["missing_evidence"]} >= {"executable_unavailable", "network_unavailable"}

    def test_matching_executable_and_owned_listener_support_role(self):
        for role,port in [("kubelet", 10250), ("kube-proxy", 10256)]:
            with self.subTest(role=role):
                p = process(name=role, executable="/custom/bin/" + role)
                result = identify(inventory(p), network((p, [socket(port=port)])))
                row = result["records"][0]
                assert row["classification"] == "supported" and row["role"] == role
                assert row["category"] == "node_component"
                assert any(e["code"] == "owned_listener" for e in row["supporting_evidence"])
                assert all(e["source_refs"] for e in row["supporting_evidence"])

    def test_remote_server_port_does_not_identify_client(self):
        p = process(name="curl", executable="/usr/bin/curl")
        s = socket(port=42000, state=1)
        s["remote"]["port"] = 10250
        assert identify(inventory(p), network((p, [s])))["records"] == []

    def test_named_candidate_is_not_promoted_by_remote_port(self):
        p = process()
        s = socket(port=42000, state=1)
        s["remote"]["port"] = 10250
        assert identify(inventory(p), network((p, [s])))["records"][0]["classification"] == "candidate"

    def test_name_executable_conflict_cannot_be_hidden_by_listener(self):
        p = process(executable="/usr/bin/python3")
        row = identify(inventory(p), network((p, [socket()])))["records"][0]
        assert row["classification"] == "conflicting"
        assert row["conflicting_evidence"][0]["code"] == "executable_name_conflict"

    def test_pid_reuse_or_incomplete_identity_prevents_socket_join(self):
        for field,value in [("start_boottime_ns", 999), ("task_address", "0xffffabc"),
                                                ("start_boottime_ns", None)]:
            with self.subTest(field=field):
                p = process()
                net = network((p, [socket()]))
                net["processes"]["100"]["identity_evidence"][field] = value
                row = identify(inventory(p), net)["records"][0]
                assert row["classification"] == "candidate"
                assert any(e["code"] == "process_instance_mismatch" for e in row["missing_evidence"])

    def test_other_capture_socket_evidence_is_not_joined(self):
        for field,value in [("boot_id", "boot-b"), ("sha256", "b" * 64), ("node", "elsewhere")]:
            with self.subTest(field=field):
                p = process()
                net = network((p, [socket()]))
                net["input"]["capture"][field] = value
                row = identify(inventory(p), net)["records"][0]
                assert row["classification"] == "candidate"
                assert any(e["code"] == "capture_mismatch" for e in row["missing_evidence"])

    def test_socket_without_owning_fd_is_not_support(self):
        p = process()
        row = identify(inventory(p), network((p, [socket(pid=999)])))["records"][0]
        assert row["classification"] == "candidate"

    def test_unsupported_components_and_substring_matches_are_excluded(self):
        for name in ["k3s", "kube-apiserver", "etcd", "kubelet-helper"]:
            with self.subTest(name=name):
                assert identify(inventory(process(name=name, executable="/bin/" + name)))["records"] == []

    def test_partial_path_is_not_treated_as_complete_executable_identity(self):
        p = process()
        p["executable"]["status"] = "partial"
        row = identify(inventory(p), network((p, [socket()])))["records"][0]
        assert row["classification"] == "candidate"

    def test_custom_port_preserves_observation_without_false_conflict(self):
        p = process()
        row = identify(inventory(p), network((p, [socket(port=11250)])))["records"][0]
        assert row["classification"] == "candidate" and not row["conflicting_evidence"]
        assert row["observed_sockets"][0]["local"]["port"] == 11250

    def test_runtime_listener_does_not_establish_kubernetes_membership(self):
        for role,exe,path in [("containerd", "containerd", "/run/containerd/containerd.sock"),
                                                 ("crio", "crio", "/var/run/crio/crio.sock")]:
            with self.subTest(role=role):
                p = process(name=exe, executable="/bin/" + exe)
                row = identify(inventory(p), network((p, [socket(protocol="unix", name=path)])))["records"][0]
                assert row["role"] == role and row["classification"] == "supported"
                assert row["category"] == "container_runtime" and row["kubernetes_context"] == "unknown"

    def test_runtime_peer_requires_verified_kubelet_and_direct_socket_objects(self):
        kubelet, runtime = process(), process(200, "containerd", "/bin/containerd")
        client = socket(protocol="unix", state=1, sk="0x1110")
        server = socket(pid=200, protocol="unix", state=1, sk="0x2220")
        client["peer_sk_address"], server["peer_sk_address"] = "0x2220", "0x1110"
        client["peers"] = [{"method": "unix_peer_pointer", "reciprocal": True, "sk_address": "0x2220",
                            "owners": deepcopy(server["descriptors"])}]
        net = network((kubelet, [socket(), client]), (runtime, [server]))
        result = identify(inventory(kubelet, runtime), net)
        assert result["records"][1]["kubernetes_context"] == "kubelet_peer_observed"
        net["processes"]["200"]["identity_evidence"]["start_boottime_ns"] = 1
        assert identify(inventory(kubelet, runtime), net)["records"][1]["kubernetes_context"] == "unknown"

    def test_no_candidates_with_partial_inventory_is_not_complete_absence(self):
        result = identify(inventory(process(name="other", executable="/bin/other"), status="partial"))
        assert result["status"] == "partial" and result["records"] == []
        assert result["coverage"]["task_list_closed"] is False

    def test_unjoinable_process_observations_make_coverage_partial(self):
        p = process()
        net = network((p, [socket()]))
        net["processes"]["100"]["identity_evidence"]["start_boottime_ns"] = 123
        result = identify(inventory(p), net)
        assert result["status"] == "partial"

    def test_failed_network_stage_does_not_promote_from_leftover_rows(self):
        p = process()
        net = network((p, [socket()]))
        net["status"] = "failed"
        assert identify(inventory(p), net)["records"][0]["classification"] == "candidate"

    def test_listener_requires_a_valid_socket_object_reference(self):
        for address in [None, "0x0", "invalid"]:
            with self.subTest(address=address):
                p = process()
                assert identify(inventory(p), network((p, [socket(sk=address or "0x1000") | {"sk_address": address}])))[
                    "records"][0]["classification"] == "candidate"

    def test_kubelet_owned_unix_listener_can_support_nondefault_tcp_port(self):
        p = process()
        s = socket(protocol="unix", name="/var/lib/kubelet/device-plugins/kubelet.sock")
        assert identify(inventory(p), network((p, [s])))["records"][0]["classification"] == "supported"

    def test_partial_fd_failure_is_distinct_from_an_observed_empty_socket_list(self):
        for partial in [False, True]:
            with self.subTest(partial=partial):
                from kernel_analyzer.relations.process_output import resolve_pointer

                p = process()
                net = network((p, []))
                if partial:
                    net["status"] = "partial"
                    net["processes"]["100"].update(status="partial", errors=[
                        {"scope": "fd_table", "error": "FD bitmap page not captured"}])
                result = identify(inventory(p), net)
                row = result["records"][0]
                assert row["classification"] == "candidate"
                failures = [e for e in row["missing_evidence"] if e["code"] == "network_partial"]
                assert bool(failures) is partial
                if partial:
                    assert "FD bitmap page not captured" in str(failures[0]["value"])
                    ref = next(r for r in failures[0]["source_refs"] if r["report_path"].endswith("network.json"))
                    assert "FD bitmap page not captured" in str(resolve_pointer(net, ref["json_pointer"]))
                    assert result["status"] == "partial"
                else:
                    assert result["status"] == "complete"

    def test_shim_is_a_helper_candidate_with_full_executable_name(self):
        p = process(name="containerd-shim", executable="/bin/containerd-shim-runc-v2")
        row = identify(inventory(p))["records"][0]
        assert row["role"] == "containerd-shim-runc-v2" and row["category"] == "runtime_helper"
        assert row["classification"] == "candidate"
