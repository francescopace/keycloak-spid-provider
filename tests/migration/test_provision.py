"""Exercise the provisioning commands without a Keycloak server or credentials."""

import io
import json
import os
import runpy
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[2] / "spid-providers/configure.py"
ALIAS = "spidtestidp"
INSTANCES = "identity-provider/instances"


class ProvisionTest(unittest.TestCase):
    def invoke(self, *args, alias=ALIAS, status=0, results=None):
        output = io.StringIO()
        argv = [str(SCRIPT), "--realm", "demo", "--alias", alias, *args]
        with (
            patch.dict(os.environ, KCADM="/example/kcadm.sh"),
            patch.object(sys, "argv", argv),
            patch("subprocess.run", side_effect=results) as run,
            redirect_stdout(output),
            redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as exit_code,
        ):
            runpy.run_path(str(SCRIPT), run_name="__main__")
        self.assertEqual(status, exit_code.exception.code)
        return output.getvalue(), run.call_args_list

    def test_preview_keeps_the_disabled_provider_and_local_username(self):
        text, calls = self.invoke()
        self.assertFalse(calls)
        plan = json.loads(text)
        self.assertEqual("demo", plan["realm"])
        (provider,) = plan["identityProviders"]
        self.assertEqual(ALIAS, provider["alias"])
        self.assertEqual("saml-spid", provider["providerId"])
        self.assertIs(provider["enabled"], False)
        mappers = plan["identityProviderMappers"]
        self.assertEqual(5, len(mappers))
        self.assertEqual({ALIAS}, {m["identityProviderAlias"] for m in mappers})
        (username,) = [
            m["config"] for m in mappers if m["identityProviderMapper"] == "spid-saml-username-idp-mapper"
        ]
        self.assertEqual("LOCAL", username["target"])
        self.assertEqual("${ATTRIBUTE.fiscalNumber}", username["template"])

    def test_preview_preserves_a_legacy_template_provider_id(self):
        template = json.loads(self.invoke()[0])
        template["identityProviders"][0]["providerId"] = "spid"
        with patch.object(Path, "read_text", return_value=json.dumps(template)):
            text, calls = self.invoke()
        self.assertFalse(calls)
        self.assertEqual(template, json.loads(text))

    def test_all_optional_attributes_are_opt_in_and_deduplicated(self):
        names = {
            "address",
            "companyName",
            "countyOfBirth",
            "dateOfBirth",
            "digitalAddress",
            "gender",
            "ivaCode",
            "mobilePhone",
            "placeOfBirth",
            "spidCode",
        }
        args = [arg for name in sorted(names) for arg in ("--attribute", name)]
        text, calls = self.invoke(*args, "--attribute", "gender", alias="arubaid")
        self.assertFalse(calls)
        extras = json.loads(text)["identityProviderMappers"][5:]
        self.assertEqual(len(names), len(extras))
        self.assertEqual(names, {m["config"]["attribute.name"] for m in extras})
        for mapper in extras:
            self.assertEqual("arubaid", mapper["identityProviderAlias"])
            self.assertEqual("spid-user-attribute-idp-mapper", mapper["identityProviderMapper"])
            self.assertEqual("spid-" + mapper["config"]["attribute.name"], mapper["config"]["user.attribute"])

    def test_apply_only_creates_the_previewed_objects_with_the_selected_config(self):
        args = ("--attribute", "dateOfBirth", "--config", "/path with spaces/kcadm.config")
        plan = json.loads(self.invoke(*args)[0])
        _, calls = self.invoke(*args, "--apply")
        payloads = plan["identityProviders"] + plan["identityProviderMappers"]
        self.assertEqual(7, len(calls))
        for index, call in enumerate(calls):
            resource = f"{INSTANCES}/{ALIAS}/mappers" if index else INSTANCES
            self.assertEqual(
                ["/example/kcadm.sh", "create", resource, "-r", "demo", "-f", "-", *args[-2:]], call.args[0]
            )
            self.assertTrue(call.kwargs["check"])
            self.assertEqual(payloads[index], json.loads(call.kwargs["input"]))

    def test_conflict_or_mapper_failure_stops_without_update_or_delete(self):
        failure = subprocess.CalledProcessError(1, ["kcadm.sh", "create"])
        for results in ([failure], [None, failure]):
            _, calls = self.invoke("--apply", status=1, results=results)
            self.assertEqual(len(results), len(calls))
            self.assertTrue(all(call.args[0][1] == "create" for call in calls))

    def test_rejects_unknown_alias_or_attribute_before_contacting_keycloak(self):
        self.assertFalse(self.invoke("--apply", alias="missing", status=2)[1])
        self.assertFalse(self.invoke("--apply", "--attribute", "../other", status=2)[1])
