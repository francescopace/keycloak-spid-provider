import json
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "docs" / "migrate-spid-provider-id.py"
SECRET = "PRIVATE-VALUE-DO-NOT-PRINT"


def provider(alias, kind="spid", enabled=True):
    return {
        "alias": alias,
        "internalId": "id-" + alias,
        "providerId": kind,
        "enabled": enabled,
        "config": {"clientSecret": SECRET, "providerId": "spid"},
    }


class ProviderIdTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.source = Path(temp.name) / "export"
        self.source.mkdir()
        self.target = Path(temp.name) / "converted"
        self.write = ("--output", self.target, "--expected-users", "3")
        self.realm = self.source / "spid-realm.json"
        providers = [provider("spid"), provider("disabled", enabled=False), provider("new", "saml-spid")]
        providers.append(provider("other", "oidc"))
        mapper = {
            "id": "mapper-id",
            "name": "spid",
            "identityProviderAlias": "spid",
            "identityProviderMapper": "spid-saml-username-idp-mapper",
            "config": {"template": "${ATTRIBUTE.fiscalNumber}"},
        }
        self.data = {
            "id": "realm-id",
            "realm": "spid",
            "keycloakVersion": "26.6.10.redhat-00001",
            "identityProviders": providers,
            "identityProviderMappers": [mapper],
        }
        self.realm.write_text(json.dumps(self.data))
        for i, batch in enumerate(("users-0", "users-1", "federated-users-0")):
            field = "federatedUsers" if batch.startswith("federated") else "users"
            link = {"identityProvider": "spid", "userId": f"spid-{i}", "userName": SECRET}
            user = {"id": str(i), "username": f"user-{i}", "federatedIdentities": [link]}
            (self.source / f"spid-{batch}.json").write_text(json.dumps({"realm": "spid", field: [user]}))

    def check_cli(self, code, *args, source=None):
        result = subprocess.run(
            [sys.executable, "-B", SCRIPT, source or self.source, *args],
            text=True,
            capture_output=True,
            check=False,
        )
        log = result.stdout + result.stderr
        self.assertNotIn(SECRET, log)
        self.assertNotIn("Traceback", log)
        self.assertEqual(code, result.returncode, log)

    def test_only_factory_ids_change(self):
        original = {p.name: p.read_bytes() for p in self.source.iterdir()}
        self.check_cli(0)
        self.assertFalse(self.target.exists())
        self.check_cli(0, *self.write)
        self.assertEqual(0o700, stat.S_IMODE(self.target.stat().st_mode))
        self.assertEqual(original.keys(), {p.name for p in self.target.iterdir()})
        for name, raw in original.items():
            path = self.target / name
            self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode))
            self.assertEqual(raw, (self.source / name).read_bytes())
            if name != self.realm.name:
                self.assertEqual(raw, path.read_bytes())
        for provider in self.data["identityProviders"][:2]:
            provider["providerId"] = "saml-spid"
        self.assertEqual(self.data, json.loads((self.target / self.realm.name).read_bytes()))
        self.check_cli(0, source=self.target)

    def test_no_overwrite(self):
        self.target.mkdir()
        self.check_cli(2, *self.write)
        self.assertEqual([], list(self.target.iterdir()))

    def test_require_independent_user_count_and_complete_batches(self):
        self.check_cli(2, "--output", self.target)
        self.check_cli(2, "--output", self.target, "--expected-users", "2")
        batch = self.source / "spid-users-1.json"
        batch.rename(self.source / "spid-users-2.json")
        self.check_cli(2, *self.write)
        for batch in self.source.glob("*-users-*.json"):
            batch.unlink()
        self.check_cli(2, "--output", self.target, "--expected-users", "0")
        self.assertFalse(self.target.exists())

    def test_reject_ambiguous_or_masked_exports(self):
        original = self.realm.read_text()
        for data in (original.replace('"disabled"', '"spid"'), original.replace(SECRET, "**********"), "{"):
            self.realm.write_text(data)
            self.check_cli(2, *self.write)
            self.assertFalse(self.target.exists())

    def test_reject_users_from_another_realm(self):
        batch = self.source / "spid-users-1.json"
        data = json.loads(batch.read_bytes())
        data["realm"] = "other"
        batch.write_text(json.dumps(data))
        self.check_cli(2, *self.write)
        self.assertFalse(self.target.exists())

    def test_reject_duplicate_users_and_orphan_links(self):
        batch = self.source / "spid-users-1.json"
        data = json.loads(batch.read_bytes())
        user = data["users"][0]
        user["id"] = "0"
        batch.write_text(json.dumps(data))
        self.check_cli(2, *self.write)
        user["id"] = "1"
        user["federatedIdentities"][0]["identityProvider"] = "unknown"
        batch.write_text(json.dumps(data))
        self.check_cli(2, *self.write)
        self.assertFalse(self.target.exists())
