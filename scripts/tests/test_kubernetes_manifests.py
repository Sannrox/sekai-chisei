"""Kubernetes manifest invariants, asserted on the parsed YAML (#3002).

Each fact is checked on the field that carries it, so a value in the wrong
place fails. Image tag and literal environment values stay in
tests/deploy_kubernetes_manifest.rs.
"""

import pathlib
import unittest

import yaml

MANIFESTS = pathlib.Path(__file__).resolve().parents[2] / "deploy" / "kubernetes" / "manifests"


def load(name: str) -> dict:
    return yaml.safe_load((MANIFESTS / name).read_text())


def load_all(name: str) -> list:
    return list(yaml.safe_load_all((MANIFESTS / name).read_text()))


class StatefulSet(unittest.TestCase):
    def setUp(self):
        self.pod = load("10-statefulset.yaml")["spec"]["template"]["spec"]
        self.containers = self.pod["containers"]

    def test_ops_listens_on_every_address_for_kubelet_probes(self):
        for container in self.containers:
            with self.subTest(container=container["name"]):
                env = {entry["name"]: entry.get("value") for entry in container.get("env", [])}
                self.assertEqual(env.get("OPS_BIND"), "0.0.0.0")

    def test_the_http_projection_listens_on_every_address_on_its_named_port(self):
        for container in self.containers:
            with self.subTest(container=container["name"]):
                env = {entry["name"]: entry.get("value") for entry in container.get("env", [])}
                self.assertEqual(env.get("SEKAI_HTTP_BIND"), "0.0.0.0")
                ports = {port["name"]: port["containerPort"] for port in container["ports"]}
                self.assertEqual(ports.get("http"), 50080)

    def test_probes_hit_the_ops_port(self):
        for container in self.containers:
            ports = {port["name"]: port["containerPort"] for port in container["ports"]}
            self.assertEqual(ports.get("ops"), 9464)
            for probe, path in (("livenessProbe", "/healthz"), ("readinessProbe", "/readyz")):
                with self.subTest(container=container["name"], probe=probe):
                    self.assertEqual(container[probe]["httpGet"], {"path": path, "port": "ops"})

    def test_gateway_settings_come_only_from_the_optional_secret(self):
        # #3173: without the Secret the pod starts as before, and the gateway
        # key is never a literal in the manifest.
        for container in self.containers:
            env = {entry["name"]: entry for entry in container.get("env", [])}
            for name in (
                "CHISEI_GATEWAY_KEY",
                "CHISEI_GATEWAY_URL",
                "CHISEI_GATEWAY_PROVIDED_PROVIDERS",
            ):
                with self.subTest(container=container["name"], variable=name):
                    self.assertNotIn("value", env[name])
                    self.assertEqual(
                        env[name]["valueFrom"],
                        {
                            "secretKeyRef": {
                                "name": "sekai-chisei-gateway",
                                "key": name,
                                "optional": True,
                            }
                        },
                    )

    def test_caller_trust_settings_come_only_from_the_optional_secret(self):
        # #3602: a patched env list is lost on the next apply, so the product
        # itself reads these; the pod still starts without the Secret.
        for container in self.containers:
            env = {entry["name"]: entry for entry in container.get("env", [])}
            for name in (
                "SEKAI_TLS_CLIENT_CA",
                "SEKAI_ASSERTION_ISSUER",
                "SEKAI_ASSERTION_AUDIENCE",
                "SEKAI_ASSERTION_HMAC_KEY",
                "SEKAI_ASSERTION_ED25519_KEYS",
                "SEKAI_ASSERTION_ACCEPT_HMAC",
            ):
                with self.subTest(container=container["name"], variable=name):
                    self.assertNotIn("value", env[name])
                    self.assertEqual(
                        env[name]["valueFrom"],
                        {
                            "secretKeyRef": {
                                "name": "sekai-chisei-caller-trust",
                                "key": name,
                                "optional": True,
                            }
                        },
                    )

    def test_only_the_client_ca_is_mounted_from_the_caller_trust_secret(self):
        # SEKAI_TLS_CLIENT_CA is a path, so the CA needs a file; the HMAC key
        # in the same Secret does not become one.
        volumes = {volume["name"]: volume for volume in self.pod["volumes"]}
        self.assertEqual(
            volumes["caller-trust"]["secret"],
            {
                "secretName": "sekai-chisei-caller-trust",
                "optional": True,
                "items": [{"key": "client-ca.crt", "path": "client-ca.crt"}],
            },
        )
        for container in self.containers:
            mounts = {mount["name"]: mount for mount in container["volumeMounts"]}
            self.assertEqual(
                mounts["caller-trust"],
                {"name": "caller-trust", "mountPath": "/caller-trust", "readOnly": True},
            )

    def test_pod_meets_restricted_pod_security(self):
        context = self.pod["securityContext"]
        self.assertTrue(context["runAsNonRoot"])
        self.assertEqual(context["runAsUser"], 999)
        self.assertEqual(context["fsGroup"], 999)
        self.assertEqual(context["seccompProfile"], {"type": "RuntimeDefault"})
        # fsGroup owns /data, so no root init container is needed.
        self.assertNotIn("initContainers", self.pod)

    def test_every_container_meets_restricted_pod_security(self):
        for container in self.containers:
            with self.subTest(container=container["name"]):
                context = container["securityContext"]
                self.assertIs(context["allowPrivilegeEscalation"], False)
                self.assertEqual(context["capabilities"]["drop"], ["ALL"])
                self.assertNotEqual(context.get("runAsUser"), 0)
                self.assertIsNot(context.get("runAsNonRoot"), False)


class EzuAdapter(unittest.TestCase):
    def setUp(self):
        documents = load_all("30-ezu-adapter.yaml")
        kinds = {document["kind"]: document for document in documents}
        self.config = kinds["ConfigMap"]
        self.deployment = kinds["Deployment"]
        self.pod = self.deployment["spec"]["template"]["spec"]
        self.container = self.pod["containers"][0]

    def test_two_replicas_and_no_leader(self):
        self.assertEqual(self.deployment["spec"]["replicas"], 2)
        self.assertEqual(self.container["command"], ["ezu-adapter"])
        self.assertNotIn("volumeClaimTemplates", self.deployment["spec"])

    def test_ops_listens_on_every_address_for_kubelet_probes(self):
        env = {entry["name"]: entry.get("value") for entry in self.container.get("env", [])}
        self.assertEqual(env.get("OPS_BIND"), "0.0.0.0")
        ports = {port["name"]: port["containerPort"] for port in self.container["ports"]}
        self.assertEqual(ports.get("ops"), 9464)
        for probe, path in (("livenessProbe", "/healthz"), ("readinessProbe", "/readyz")):
            self.assertEqual(self.container[probe]["httpGet"], {"path": path, "port": "ops"})

    def test_ezu_credentials_come_only_from_the_optional_secret(self):
        env = {entry["name"]: entry for entry in self.container.get("env", [])}
        for name in ("EZU_URL", "EZU_TOKEN", "SEKAI_CREDENTIAL"):
            with self.subTest(variable=name):
                self.assertNotIn("value", env[name])
                self.assertEqual(
                    env[name]["valueFrom"],
                    {
                        "secretKeyRef": {
                            "name": "sekai-chisei-ezu",
                            "key": name,
                            "optional": True,
                        }
                    },
                )
        self.assertNotIn("EZU_URL", self.config.get("data", {}))
        self.assertNotIn("EZU_TOKEN", self.config.get("data", {}))

    def test_dependency_document_and_config_are_mounted(self):
        env = {entry["name"]: entry.get("value") for entry in self.container.get("env", [])}
        self.assertEqual(
            env.get("TENKAI_DEPENDENCIES_FILE"),
            "/etc/tenkai/tenkai-dependencies.json",
        )
        self.assertEqual(env.get("EZU_ADAPTER_CONFIG_FILE"), "/etc/ezu/adapter.json")
        volumes = {volume["name"]: volume for volume in self.pod["volumes"]}
        self.assertEqual(
            volumes["tenkai-dependencies"]["configMap"]["name"],
            "tenkai-dependencies-${TENKAI_INSTANCE}",
        )
        self.assertTrue(volumes["tenkai-dependencies"]["configMap"]["optional"])
        self.assertNotIn("items", volumes["tenkai-dependencies"]["configMap"])
        self.assertEqual(
            volumes["tls"]["secret"],
            {
                "secretName": "sekai-chisei-tls",
                "items": [{"key": "tls.crt", "path": "tls.crt"}],
            },
        )

    def test_pod_meets_restricted_pod_security(self):
        context = self.pod["securityContext"]
        self.assertTrue(context["runAsNonRoot"])
        self.assertEqual(context["runAsUser"], 999)
        self.assertEqual(context["seccompProfile"], {"type": "RuntimeDefault"})
        container = self.container["securityContext"]
        self.assertIs(container["allowPrivilegeEscalation"], False)
        self.assertEqual(container["capabilities"]["drop"], ["ALL"])


class Service(unittest.TestCase):
    def test_exposes_grpc_ops_and_http_by_name_and_number(self):
        service = load("20-service.yaml")
        self.assertEqual(service["kind"], "Service")
        self.assertEqual(service["spec"]["selector"], {"app": "sekai-chisei"})
        ports = {
            port["name"]: (port["port"], port["targetPort"]) for port in service["spec"]["ports"]
        }
        self.assertEqual(
            ports,
            {"grpc": (50051, "grpc"), "ops": (9464, "ops"), "http": (50080, "http")},
        )


if __name__ == "__main__":
    unittest.main()
