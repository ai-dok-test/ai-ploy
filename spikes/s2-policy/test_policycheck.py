"""Unit-Tests für den Policy-Validator (Spike S2).

Aufruf:  python3 -m unittest spikes/s2-policy/test_policycheck.py
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import policycheck as pc  # noqa: E402


class ParsingTest(unittest.TestCase):
    def test_sizes(self):
        self.assertEqual(pc.parse_size("1g"), 1 << 30)
        self.assertEqual(pc.parse_size("256m"), 256 << 20)
        self.assertEqual(pc.parse_size("1gb"), 1 << 30)
        self.assertEqual(pc.parse_size("512MB"), 512 << 20)
        self.assertEqual(pc.parse_size(1073741824), 1073741824.0)
        self.assertEqual(pc.parse_size("1.5g"), 1.5 * (1 << 30))
        self.assertIsNone(pc.parse_size("abc"))

    def test_durations(self):
        self.assertEqual(pc.parse_duration("1m30s"), 90.0)
        self.assertEqual(pc.parse_duration("500ms"), 0.5)
        self.assertEqual(pc.parse_duration("10m"), 600.0)
        self.assertIsNone(pc.parse_duration("soon"))

    def test_images(self):
        for image in ["localhost:5000/a", "127.0.0.1/a", "10.0.0.5:5000/a", "192.168.1.2/a",
                      "172.16.0.1/a", "169.254.169.254/a", "host.docker.internal/a", "[::1]/a"]:
            self.assertTrue(pc.is_local_image(image), image)
        for image in ["nginx:alpine", "library/nginx", "bitnami/redis:7", "ghcr.io/o/a:1",
                      "registry.example.com/a", "quay.io/x/y"]:
            self.assertFalse(pc.is_local_image(image), image)


class ValidateTest(unittest.TestCase):
    def rules(self, cfg, root=None):
        return {v["rule"] for v in pc.validate(cfg, root)}

    def test_clean_minimal(self):
        self.assertEqual(self.rules({"services": {"web": {"image": "nginx:alpine"}}}), set())

    def test_bind_inside_repo_allowed(self):
        with tempfile.TemporaryDirectory() as root:
            os.mkdir(os.path.join(root, "data"))
            cfg = {"services": {"web": {"image": "nginx:alpine", "volumes": [
                {"type": "bind", "source": os.path.join(root, "data"), "target": "/data"}]}}}
            self.assertEqual(self.rules(cfg, root), set())

    def test_symlink_escape_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            os.symlink("/etc", os.path.join(root, "link"))
            cfg = {"services": {"web": {"image": "nginx:alpine", "volumes": [
                {"type": "bind", "source": "link", "target": "/host"}]}}}
            self.assertIn("bind_mount_outside_repo", self.rules(cfg, root))

    def test_absolute_bind_without_root_rejected(self):
        cfg = {"services": {"web": {"volumes": [{"type": "bind", "source": "/etc", "target": "/host"}]}}}
        self.assertIn("bind_mount_outside_repo", self.rules(cfg))

    def test_stack_totals(self):
        cfg = {"services": {f"s{i}": {"image": "nginx:alpine", "deploy": {"resources": {"limits": {"memory": "4g"}}}} for i in range(2)}}
        self.assertIn("stack_memory_exceeded", self.rules(cfg))
        cfg = {"services": {f"s{i}": {"image": "nginx:alpine", "deploy": {"resources": {"limits": {"cpus": "3"}}}} for i in range(2)}}
        self.assertIn("stack_cpu_exceeded", self.rules(cfg))

    def test_replicas(self):
        self.assertIn("too_many_replicas", self.rules({"services": {"a": {"deploy": {"replicas": 5}}}}))
        cfg = {"services": {f"s{i}": {"deploy": {"replicas": 3}} for i in range(3)}}
        self.assertIn("too_many_replicas_total", self.rules(cfg))

    def test_labels_forms(self):
        self.assertIn("platform_label", self.rules({"services": {"web": {"labels": ["aiploy.project=x"]}}}))
        self.assertIn("platform_label", self.rules({"services": {"web": {"labels": {"com.docker.compose.project": "x"}}}}))

    def test_secret_reference(self):
        cfg = {"services": {"db": {"secrets": ["pw"]}}, "secrets": {"pw": {"file": "./pw.txt"}}}
        self.assertEqual(self.rules(cfg, "."), set())
        cfg = {"services": {"db": {"secrets": ["../../etc/shadow"]}}}
        self.assertIn("secret_outside_repo", self.rules(cfg, "/tmp"))

    def test_ulimits_and_shm(self):
        cfg = {"services": {"web": {"ulimits": {"nofile": {"soft": 1024, "hard": 2048}, "nproc": 100}, "shm_size": "512m"}}}
        rules = self.rules(cfg)
        self.assertIn("ulimits", rules)
        self.assertIn("shm_size", rules)

    def test_host_namespaces(self):
        for key in ("pid", "ipc", "uts", "userns_mode", "cgroup"):
            self.assertIn(key + "_host", self.rules({"services": {"web": {key: "host"}}}), key)

    def test_invalid_config(self):
        self.assertIn("invalid_config", self.rules({}))


class RawScanTest(unittest.TestCase):
    def setUp(self):
        try:
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("python3-yaml fehlt (auf der Ziel-VM installiert)")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def scan(self, filename, text):
        path = os.path.join(self.root, filename)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        violations = []
        pc.scan_raw_file(path, self.root, violations)
        return {v["rule"] for v in violations}

    def test_env_file_outside(self):
        rules = self.scan("c.yaml", "services:\n  web:\n    image: x\n    env_file:\n      - /etc/environment\n")
        self.assertIn("env_file_outside_repo", rules)

    def test_env_file_inside_ok(self):
        rules = self.scan("c.yaml", "services:\n  web:\n    image: x\n    env_file:\n      - ./app.env\n")
        self.assertNotIn("env_file_outside_repo", rules)

    def test_mem_swappiness(self):
        rules = self.scan("c.yaml", "services:\n  web:\n    image: x\n    mem_swappiness: 0\n")
        self.assertIn("mem_swappiness", rules)

    def test_include_followed(self):
        self.scan("sub.yaml", "services:\n  web:\n    image: x\n    env_file:\n      - /etc/shadow\n")
        rules = self.scan("main.yaml", "include:\n  - ./sub.yaml\n")
        self.assertIn("env_file_outside_repo", rules)


if __name__ == "__main__":
    unittest.main()
