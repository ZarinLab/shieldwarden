"""Disconnected site integration, policy boundaries and invalid configurations."""
from pathlib import Path
import json
import subprocess
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]


def render(*args, invalid=False):
    result = subprocess.run(
        ["helm", "template", "edge", "chart/waf-hop", *args],
        text=True, capture_output=True, cwd=ROOT, check=False,
    )
    if invalid:
        if not result.returncode or result.stdout:
            raise AssertionError("invalid values did not fail closed")
        return None
    if result.returncode:
        raise AssertionError(result.stderr)
    objects = {}
    for doc in yaml.safe_load_all(result.stdout):
        key = doc["kind"], doc["metadata"]["name"]
        if key in objects:
            raise AssertionError(key)
        objects[key] = doc
    return objects


SITE = ("-f", "examples/site.yaml")
DENY = ("--set", "ciliumDenyWorld=true")


class Site(unittest.TestCase):
    def test_inspection_bundle(self):
        flag = "site.bundles[0].includeInspection"
        key = "inspection.py"
        original = render(*SITE)["ConfigMap", "edge-settings"]["data"]
        self.assertNotIn(key, original)
        data = render(*SITE, "--set", flag + "=true")["ConfigMap", "edge-settings"]["data"]
        self.assertEqual(data.pop(key), (ROOT / "chart/waf-hop/files" / key).read_text())
        self.assertEqual(original, data)
        for source in ("text", "binary"):
            render(*SITE, "--set", flag + "=true", "--set-string",
                   "site.bundles[0]." + source + r".inspection\.py=bad", invalid=True)
        render(*SITE, "--set-string", flag + "=yes", invalid=True)

    def test_limits_are_opt_in_and_roll_the_pods(self):
        def parts(docs):
            pod = docs["Deployment", "edge"]["spec"]["template"]["spec"]
            return pod, [name for kind, name in docs if kind == "ConfigMap" and name.startswith("edge-limits-")]
        before = render(*SITE, "--set", "limits.bodyMegabytes=500")
        self.assertEqual(before, render(*SITE))
        on = "site.useLimits=true"
        docs = render(*SITE, "--set", on)
        pod, (name,) = parts(docs)
        self.assertEqual({key for key in docs} - {key for key in before}, {("ConfigMap", name)})
        self.assertEqual(set(docs["ConfigMap", name]["data"]), {"agent.json", "http.conf", "location.conf"})
        self.assertIn(dict(name="limits", configMap=dict(name=name)), pod["volumes"])
        paths = [[m["mountPath"] for m in c["volumeMounts"] if m["name"] == "limits"] for c in pod["containers"]]
        self.assertEqual(paths[:2], [["/etc/nginx/limits/http.conf", "/etc/nginx/limits/location.conf"],
                                     ["/opt/limits/agent.json"]])
        # Only the addition changes, and another value gives another name.
        for container in pod["containers"]:
            container["volumeMounts"] = [m for m in container["volumeMounts"] if m["name"] != "limits"]
        pod["volumes"] = [v for v in pod["volumes"] if v["name"] != "limits"]
        del docs["ConfigMap", name]
        self.assertEqual(docs, before)
        _, (other,) = parts(render(*SITE, "--set", on + ",limits.requestMinutes=2"))
        self.assertNotEqual(name, other)
        render(*SITE, "--set", on + ",limits.clientUploads.enforce=true", invalid=True)
        render(*SITE, "--set-string", "site.useLimits=yes", invalid=True)
        volumes = yaml.safe_load((ROOT / "examples/site.yaml").read_text())["site"]["hop"]["volumes"]
        volumes.append(dict(name="limits", emptyDir={}))
        render(*SITE, "--set", on, "--set-json", "site.hop.volumes=" + json.dumps(volumes), invalid=True)
        for role, path in (("proxy", "/etc/nginx/limits"), ("agent", "/opt/limits/agent.json")):
            mounts = yaml.safe_load((ROOT / "examples/site.yaml").read_text())["site"]["hop"][role]["volumeMounts"]
            mounts.append(dict(name=mounts[0]["name"], mountPath=path))
            render(*SITE, "--set", on, "--set-json", f"site.hop.{role}.volumeMounts=" + json.dumps(mounts), invalid=True)

    def test_companion_bundle(self):
        flag = "site.bundles[0].includeCompanionDrain"
        base = "site.bundles[0]."
        key = "companion-drain.sh"
        original = render(*SITE)["ConfigMap", "edge-settings"]["data"]
        self.assertNotIn(key, original)
        actual = render(*SITE, "--set", flag + "=true")["ConfigMap", "edge-settings"]["data"]
        self.assertEqual(actual.pop(key), (ROOT / "chart/waf-hop/files" / key).read_text())
        self.assertEqual(original, actual)
        for source in ("text", "binary"):
            render(*SITE, "--set", flag + "=true", "--set-string",
                   base + source + r".companion-drain\.sh=bad", invalid=True)
        render(*SITE, "--set-string", flag + "=yes", invalid=True)

    def test_node_ports_are_opt_in_per_service(self):
        services = yaml.safe_load((ROOT / "examples/site.yaml").read_text())["site"]["hop"]["services"]
        key = "allocateLoadBalancerNodePorts"
        services[0][key] = True
        docs = render(*SITE, "--set-json", "site.hop.services=" + json.dumps(services))
        self.assertIs(docs["Service", "public-edge"]["spec"][key], True)
        self.assertIs(docs["Service", "private-edge"]["spec"][key], False)
        services[0][key] = "false"
        render(*SITE, "--set-json", "site.hop.services=" + json.dumps(services), invalid=True)

    def test_roles(self):
        docs = render(*SITE)
        self.assertEqual(docs["ConfigMap", "edge-settings"]["data"]["routes.conf"],
                         "# Literal {{ .Release.Name }}\n")
        self.assertEqual(docs["PodDisruptionBudget", "edge"]["spec"]["minAvailable"], 1)
        for name in ("edge", "merge", "files"):
            deploy = docs["Deployment", name]["spec"]
            pod = deploy["template"]["spec"]
            self.assertFalse(pod["automountServiceAccountToken"])
            self.assertEqual(pod["dnsPolicy"], "None")
            self.assertEqual(deploy["replicas"], 2 if name == "edge" else 1)
            if name != "edge":
                self.assertEqual(deploy["strategy"]["type"], "Recreate")
        for door, port in (("public-edge", 8443), ("private-edge", 9443)):
            spec = docs["Service", door]["spec"]
            self.assertEqual(spec["selector"], {"app": "edge"})
            self.assertEqual(spec["ports"][0]["targetPort"], port)
            self.assertFalse(spec["allocateLoadBalancerNodePorts"])
        cron = docs["CronJob", "archive"]["spec"]
        self.assertEqual(cron["concurrencyPolicy"], "Forbid")
        volumes = cron["jobTemplate"]["spec"]["template"]["spec"]["volumes"]
        self.assertTrue(volumes[1]["persistentVolumeClaim"]["readOnly"])

    def test_single_node_opt_in(self):
        args = (*SITE, *DENY)
        original = render(*args)
        self.assertEqual(render(*args, "--set", "site.hop.singleNode=false"), original)
        single = render(*args, "--set", "site.hop.singleNode=true,site.hop.replicas=1")
        claim = original["PersistentVolumeClaim", "patterns"]["spec"]
        self.assertEqual(claim["accessModes"], ["ReadWriteMany"])
        claim["accessModes"] = ["ReadWriteOnce"]
        del original["PodDisruptionBudget", "edge"]
        original["Deployment", "edge"]["spec"]["replicas"] = 1
        # Both Services, TLS peers, policies, surge and backup stay identical.
        self.assertEqual(single, original)

    def test_single_node_rejections(self):
        for values in ("site.hop.singleNode=true", "site.hop.singleNode=false,site.hop.replicas=1",
                       "site.hop.singleNode=true,site.hop.replicas=0",
                       "site.hop.singleNode=true,site.hop.replicas=1,site.hop.affinity.nodeAffinity.x=y",
                       "site.hop.singleNode=true,site.hop.replicas=1,offline.enabled=false"):
            with self.subTest(values=values):
                render(*SITE, "--set", values, invalid=True)
        render(*SITE, "--set", "site.hop.replicas=1", "--set-string",
               "site.hop.singleNode=true", invalid=True)

    def test_standard_policy(self):
        docs = render(*SITE)
        self.assertFalse(any(k.startswith("Cilium") for k, _ in docs))
        policies = {n: d["spec"] for (k, n), d in docs.items() if k == "NetworkPolicy"}
        self.assertEqual(set(policies), {"edge", "merge", "files", "archive"})
        self.assertEqual(policies["files"]["egress"], [])
        self.assertEqual(policies["archive"]["ingress"], [])
        self.assertEqual(policies["archive"]["egress"][0]["to"], [{"ipBlock": {"cidr": "192.0.2.40/32"}}])
        for name, ports in (("edge", [8080, 9443, 9443]), ("merge", [9443])):
            self.assertEqual([r["ports"][0]["port"] for r in policies[name]["egress"]], ports)
        for name, peers in (("merge", ["edge"]), ("files", ["edge", "merge"])):
            rule, = policies[name]["ingress"]
            self.assertEqual(rule["ports"], [{"protocol": "TCP", "port": 9443}])
            self.assertEqual([p["podSelector"]["matchLabels"]["app"] for p in rule["from"]], peers)

    def test_optional_cilium(self):
        for args, count in ((SITE, 3), (("-f", "examples/values.yaml"), 1),
                            (("-f", "examples/values.yaml", "-f", "examples/platform.yaml"), 2)):
            docs = render(*args, *DENY)
            rules = [d["spec"] for (k, _), d in docs.items() if k == "CiliumNetworkPolicy"]
            self.assertEqual(len(rules), count)
            self.assertTrue(any(k == "NetworkPolicy" for k, _ in docs))
            for rule in rules:
                self.assertEqual(rule["egressDeny"], [{"toEntities": ["world"]}])
                self.assertTrue(rule["endpointSelector"]["matchLabels"])

    def test_external(self):
        args = ("--set-json", 'site.network={"provider":"external","acknowledgeIsolation":true}')
        docs = render(*SITE, *args)
        self.assertFalse(any("NetworkPolicy" in k for k, _ in docs))
        render(*SITE, *args, *DENY, invalid=True)

    def test_rejections(self):
        for value in (
            "platform.enabled=true", "offline.enabled=false", "site.hop.agent.image=latest",
            "site.merger.backend.securityContext.privileged=true",
            "site.hop.proxy.securityContext.allowPrivilegeEscalation=true",
            "site.storage.volumes[0].hostPath.path=/", "site.merger.selector.app=files",
            "site.backup.volumes[1].persistentVolumeClaim.readOnly=false",
            "site.network.provider=external", "site.hop.replicas=1",
            "site.network.backupIPv4=not-an-address", "site.storage.services[0].metadata.name=merge",
        ):
            with self.subTest(value=value):
                render(*SITE, "--set", value, invalid=True)
        render(*DENY, "--set", "offline.enabled=false", invalid=True)


if __name__ == "__main__":
    unittest.main()
