import json
import subprocess
import sys
import unittest
from pathlib import Path

DOCS = Path(__file__).resolve().parents[2] / "docs"
SCRIPT = DOCS / "check-spid-migration.py"
L1 = "https://www.spid.gov.it/SpidL1"
L2 = "https://www.spid.gov.it/SpidL2"
L3 = "https://www.spid.gov.it/SpidL3"
SECRET = "PRIVATE-VALUE-DO-NOT-PRINT"


def provider(alias="demo", **changes):
    config = {
        "validateSignature": "true",
        "wantAssertionsSigned": "true",
        "wantAuthnRequestsSigned": "true",
        "signingCertificate": SECRET,
        "idpEntityId": SECRET,
        "singleSignOnServiceUrl": "https://idp.example/" + SECRET,
        "authnContextClassRefs": L2,
        "forceAuthn": "true",
        "signSpMetadata": "true",
        "postBindingResponse": "true",
        "attributeConsumingServiceIndex": "1",
        "attributeConsumingServiceName": "it|" + SECRET,
        "nameIDPolicyFormat": "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
        "principalType": "ATTRIBUTE",
        "principalAttribute": "fiscalNumber",
    }
    config.update(changes)
    return {"alias": alias, "providerId": "saml-spid", "enabled": True, "config": config}


def mapper(**config):
    return {
        "identityProviderAlias": "demo",
        "identityProviderMapper": "spid-saml-username-idp-mapper",
        "name": SECRET,
        "config": config,
    }


def attribute(alias="demo", **config):
    return {
        "identityProviderAlias": alias,
        "identityProviderMapper": "spid-user-attribute-idp-mapper",
        "name": SECRET,
        "config": config or {"attribute.name": "fiscalNumber"},
    }


class PreflightTest(unittest.TestCase):
    def run_check(self, expected, data="", *args):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), *args], input=data, text=True, capture_output=True, check=False
        )
        output = result.stdout + result.stderr
        self.assertNotIn(SECRET, output)
        self.assertNotIn("Traceback", output)
        self.assertEqual(expected, result.returncode, output)
        return output

    def test_disabled_template(self):
        template = DOCS / "template-realm/realm-export.json"
        providers = json.loads(template.read_text(encoding="utf-8"))["identityProviders"]
        self.assertEqual({"saml-spid"}, {p["providerId"] for p in providers})
        output = self.run_check(0, "", str(template))
        self.assertIn("checked 0", output)
        self.assertNotIn("WARNING", output)

    def test_supported_levels_and_ignored_providers(self):
        providers = [
            provider(),
            provider("quoted", authnContextClassRefs=json.dumps(L2)),
            provider(
                "minimum",
                authnContextClassRefs=json.dumps([L2]),
                authnContextComparisonType="minimum",
            ),
            {"providerId": "spid", "alias": SECRET, "enabled": "false"},
            {"providerId": "saml", "alias": SECRET, "enabled": True},
        ]
        output = self.run_check(0, json.dumps({"identityProviders": providers}), "-")
        self.assertIn("checked 3", output)

    def test_mixed_provider_ids_share_the_first_enabled_alias_and_validation(self):
        for first_id, second_id in (("spid", "saml-spid"), ("saml-spid", "spid")):
            first = dict(provider("alpha"), providerId=first_id)
            second = dict(provider("beta"), providerId=second_id)
            realm = {
                "identityProviders": [second, first],
                "identityProviderMappers": [attribute("alpha")],
            }
            output = self.run_check(0, json.dumps(realm))
            self.assertIn("checked 2, invalid 0", output)
            self.assertNotIn("WARNING", output)
            first["config"]["singleSignOnServiceUrl"] = " "
            output = self.run_check(1, json.dumps(realm))
            self.assertIn('ERROR "alpha" missing or invalid singleSignOnServiceUrl', output)

    def test_mixed_provider_ids_must_agree_on_service_index_and_entity_id(self):
        current = provider("current", entityId=SECRET)
        legacy = dict(
            provider("legacy", entityId=SECRET + "/", attributeConsumingServiceIndex="2"), providerId="spid"
        )
        output = self.run_check(1, json.dumps({"identityProviders": [current, legacy]}))
        self.assertIn("attributeConsumingServiceIndex must match", output)
        self.assertIn("entityId must match", output)
        self.assertIn("checked 2, invalid 2", output)

    def test_legacy_provider_checks_username_mappers_without_migration_warnings(self):
        legacy = dict(provider(), providerId="spid")
        realm = {"identityProviders": [legacy], "identityProviderMappers": [attribute()]}
        self.assertNotIn("WARNING", self.run_check(0, json.dumps(realm)))
        realm["identityProviderMappers"].append(mapper(template=" "))
        output = self.run_check(1, json.dumps(realm))
        self.assertIn("missing or blank username template", output)

    def test_requires_exactly_one_level_even_for_minimum(self):
        providers = [
            provider("absent", authnContextClassRefs="[]"),
            provider("duplicate", authnContextClassRefs=json.dumps([L2, L2])),
            provider("multiple", authnContextClassRefs=json.dumps([L2, L3])),
            provider(
                "minimum",
                authnContextClassRefs=json.dumps([L2, L3]),
                authnContextComparisonType="minimum",
            ),
        ]
        output = self.run_check(1, json.dumps({"identityProviders": providers}))
        self.assertIn("checked 4, invalid 4", output)
        self.assertEqual(4, output.count("authnContextClassRefs"))

    def test_sso_url_is_required_on_enabled_aliases(self):
        missing = provider("missing")
        del missing["config"]["singleSignOnServiceUrl"]
        providers = [missing, provider("blank", singleSignOnServiceUrl="  "), provider("valid")]
        output = self.run_check(1, json.dumps({"identityProviders": providers}))
        self.assertIn("checked 3, invalid 2", output)
        self.assertEqual(2, output.count("singleSignOnServiceUrl"))

    def test_rejects_nonempty_or_malformed_declaration_references(self):
        values = ("", "  ", " [ ] ", "[]", json.dumps([SECRET]), SECRET, "null", "[] []")
        providers = [provider(str(i), authnContextDeclRefs=value) for i, value in enumerate(values)]
        output = self.run_check(1, json.dumps({"identityProviders": providers}))
        self.assertIn("checked 8, invalid 4", output)
        self.assertEqual(4, output.count("authnContextDeclRefs"))

    def test_signing_certificates_must_not_include_blank_entries(self):
        valid = [SECRET, f" {SECRET} ", f"{SECRET},", f"{SECRET},,", f"{SECRET}, {SECRET}"]
        invalid = [
            None,
            "",
            ",,",
            f", {SECRET},",
            f"{SECRET},,{SECRET}",
            f"{SECRET},  ,{SECRET}",
            f"{SECRET}, ",
        ]
        providers = [provider(str(i), signingCertificate=v) for i, v in enumerate(valid + invalid)]
        output = self.run_check(1, json.dumps({"identityProviders": providers}))
        self.assertIn("checked 12, invalid 7", output)
        for i in range(len(valid), len(providers)):
            self.assertIn(f'ERROR "{i}" missing or invalid signingCertificate', output)

    def test_rejects_unsupported_signature_algorithms_but_allows_the_default(self):
        providers = [
            provider(),
            provider("sha256", signatureAlgorithm="RSA_SHA256"),
            provider("sha512", signatureAlgorithm="RSA_SHA512"),
            provider("legacy", signatureAlgorithm="RSA_SHA1"),
            provider("invalid", signatureAlgorithm=SECRET),
            provider("blank", signatureAlgorithm=""),
        ]
        output = self.run_check(1, json.dumps({"identityProviders": providers}))
        self.assertIn("checked 6, invalid 3", output)
        self.assertEqual(3, output.count("signatureAlgorithm"))

    def test_reports_all_invalid_aliases_without_secrets(self):
        legacy = provider(
            "legacy", validateSignature="false", wantAuthnRequestsSigned=False, clientSecret=SECRET
        )
        del legacy["config"]["wantAssertionsSigned"]
        invalid = provider(
            "other",
            signingCertificate=" , ",
            idpEntityId=" ",
            authnContextComparisonType=SECRET,
            authnContextClassRefs=json.dumps([L2, SECRET]),
        )
        output = self.run_check(1, json.dumps({"identityProviders": [legacy, invalid], "users": [SECRET]}))
        for field in (
            "legacy",
            "other",
            "validateSignature",
            "wantAssertionsSigned",
            "wantAuthnRequestsSigned",
            "signingCertificate",
            "idpEntityId",
            "authnContextComparisonType",
            "authnContextClassRefs",
        ):
            self.assertIn(field, output)

    def test_force_authentication_depends_on_requested_level(self):
        l1 = provider("basic", authnContextClassRefs=L1)
        del l1["config"]["forceAuthn"]
        missing = provider("missing")
        del missing["config"]["forceAuthn"]
        providers = [
            l1,
            provider("basic-disabled", authnContextClassRefs=json.dumps([L1]), forceAuthn="false"),
            missing,
            provider("quoted", authnContextClassRefs=json.dumps(L3), forceAuthn="false"),
            provider("array", authnContextClassRefs=json.dumps([L2]), forceAuthn=False),
        ]
        realm = {"identityProviders": providers, "identityProviderMappers": [attribute("basic")]}
        output = self.run_check(1, json.dumps(realm))
        self.assertIn("checked 5, invalid 3", output)
        self.assertNotIn("basic", output)
        self.assertEqual(3, output.count("forceAuthn"))

    def test_metadata_signature_and_post_binding_are_required(self):
        missing = provider("missing")
        del missing["config"]["signSpMetadata"]
        del missing["config"]["postBindingResponse"]
        providers = [
            missing,
            provider("disabled", signSpMetadata="false", postBindingResponse=False),
            provider("artifact", artifactBindingResponse="true"),
        ]
        output = self.run_check(1, json.dumps({"identityProviders": providers}))
        self.assertIn("checked 3, invalid 3", output)
        self.assertEqual(2, output.count("postBindingResponse"))
        self.assertEqual(2, output.count("signSpMetadata"))
        self.assertIn("artifactBindingResponse", output)

    def test_transient_nameid_requires_an_attribute_principal(self):
        missing = provider("missing")
        del missing["config"]["principalType"]
        providers = [
            missing,
            provider("subject", principalType="SUBJECT"),
            provider("unknown", principalType=SECRET),
            provider("valid", principalType="FRIENDLY_ATTRIBUTE"),
        ]
        output = self.run_check(1, json.dumps({"identityProviders": providers}))
        self.assertIn("checked 4, invalid 3", output)
        self.assertEqual(3, output.count("principalType"))

    def test_rejects_missing_or_incompatible_nameid_and_principal_attribute(self):
        missing = provider("missing")
        del missing["config"]["nameIDPolicyFormat"]
        del missing["config"]["principalAttribute"]
        providers = [
            missing,
            provider("blank", nameIDPolicyFormat="", principalAttribute="  "),
            provider("persistent", nameIDPolicyFormat="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"),
            provider("friendly", principalType="FRIENDLY_ATTRIBUTE", principalAttribute=""),
        ]
        output = self.run_check(1, json.dumps({"identityProviders": providers}))
        self.assertIn("checked 4, invalid 4", output)
        self.assertEqual(3, output.count("nameIDPolicyFormat"))
        self.assertEqual(3, output.count("principalAttribute"))

    def test_attribute_service_index_range_and_default(self):
        missing = provider("missing")
        del missing["config"]["attributeConsumingServiceIndex"]
        realm = {"identityProviders": [missing, provider()], "identityProviderMappers": [attribute()]}
        output = self.run_check(0, json.dumps(realm))
        self.assertIn("attributeConsumingServiceIndex defaults to 1", output)
        self.assertEqual(1, output.count("WARNING"))
        for index in ("0", "65535"):
            self.run_check(
                0, json.dumps({"identityProviders": [provider(attributeConsumingServiceIndex=index)]})
            )
        invalid = [
            provider(str(i), attributeConsumingServiceIndex=value)
            for i, value in enumerate(("", "-1", "65536", "1.0", SECRET))
        ]
        output = self.run_check(1, json.dumps({"identityProviders": invalid}))
        self.assertEqual(len(invalid), output.count("attributeConsumingServiceIndex"))

    def test_attribute_service_index_must_match_across_enabled_aliases(self):
        seven = provider("a", attributeConsumingServiceIndex="7")
        missing = provider("b")
        del missing["config"]["attributeConsumingServiceIndex"]
        for providers in (
            [seven, missing],
            [provider("b"), seven],
            [provider("b", attributeConsumingServiceIndex="0"), seven],
        ):
            output = self.run_check(1, json.dumps({"identityProviders": providers}))
            self.assertIn("checked 2, invalid 2", output)
            self.assertIn(
                'attributeConsumingServiceIndex must match across enabled SPID aliases ["a", "b"]', output
            )
        providers = [
            seven,
            provider("b", attributeConsumingServiceIndex="07"),
            dict(provider(SECRET), enabled=False),
            dict(provider(SECRET), providerId="saml"),
        ]
        output = self.run_check(0, json.dumps({"identityProviders": providers}))
        self.assertIn("checked 2, invalid 0", output)

    def test_shared_sp_entity_id_and_implicit_realm_issuer(self):
        explicit = provider("a", entityId=SECRET)
        other = provider("b", entityId=SECRET + "/other")
        output = self.run_check(1, json.dumps({"identityProviders": [explicit, other]}))
        self.assertIn('entityId must match across enabled SPID aliases ["a", "b"]', output)
        self.assertIn("checked 2, invalid 2", output)
        implicit = [provider("empty", entityId=""), provider("absent")]
        output = self.run_check(0, json.dumps({"identityProviders": [explicit, *implicit]}))
        self.assertIn('WARNING entityId defaults to the realm issuer for ["absent", "empty"]', output)
        matching = [explicit, provider("c", entityId=SECRET, idpEntityId="another-idp")]
        for aliases in (matching, implicit):
            providers = [*aliases, dict(other, enabled=False), dict(other, providerId="saml")]
            mappers = [attribute(p["alias"]) for p in aliases]
            output = self.run_check(
                0, json.dumps({"identityProviders": providers, "identityProviderMappers": mappers})
            )
            self.assertNotIn("WARNING", output)

    def test_rejects_whitespace_sp_entity_id_even_when_aliases_agree(self):
        for count in (1, 2):
            providers = [provider(str(i), entityId="  ") for i in range(count)]
            output = self.run_check(1, json.dumps({"identityProviders": providers}))
            self.assertEqual(count, output.count("missing or invalid entityId"))

    def test_metadata_warnings_follow_the_first_enabled_spid_alias(self):
        first = provider("a")
        del first["config"]["attributeConsumingServiceName"]
        providers = [
            provider("b"),
            dict(provider("0"), enabled=False),
            dict(provider("1"), providerId="saml"),
            first,
        ]
        mappers = [attribute("b"), dict(attribute("a"), identityProviderMapper="custom")]
        realm = {"identityProviders": providers, "identityProviderMappers": mappers}
        output = self.run_check(0, json.dumps(realm))
        self.assertEqual(2, output.count('WARNING "a"'))
        self.assertIn("attributeConsumingServiceName", output)
        self.assertIn("RequestedAttribute", output)
        self.assertIn("checked 2, invalid 0", output)

        mappers.append(attribute("a"))
        first["config"]["attributeConsumingServiceName"] = "it| , |" + SECRET
        output = self.run_check(0, json.dumps(realm))
        self.assertEqual(1, output.count("WARNING"))
        self.assertIn("attributeConsumingServiceName", output)
        for name in (SECRET, "it| ,en|" + SECRET):
            first["config"]["attributeConsumingServiceName"] = name
            self.assertNotIn("WARNING", self.run_check(0, json.dumps(realm)))

    def test_warns_about_requested_attributes_without_a_name(self):
        for config in ({"attribute.friendly.name": SECRET}, {"attribute.name": "  "}):
            mappers = [attribute(), attribute(**config)]
            realm = {"identityProviders": [provider()], "identityProviderMappers": mappers}
            output = self.run_check(0, json.dumps(realm))
            self.assertEqual(1, output.count("WARNING"))
            self.assertIn("attribute.name", output)

    def test_warns_about_transient_federated_keys(self):
        mappers = [
            attribute(),
            mapper(target="BROKER_ID", template="${ALIAS}.${NAMEID}"),
            mapper(target="BROKER_ID", template="${UUID}"),
            mapper(target="BROKER_ID", template=SECRET + "${NAMEID | lowercase}"),
            mapper(target="BROKER_ID", template="${UUID|uppercase}"),
            mapper(target="BROKER_ID", template="${ATTRIBUTE.fiscalNumber}"),
            mapper(target="BROKER_USERNAME", template="${UUID}"),
            mapper(target="LOCAL", template="${NAMEID}"),
        ]
        realm = {"identityProviders": [provider()], "identityProviderMappers": mappers}
        output = self.run_check(0, json.dumps(realm))
        self.assertEqual(4, output.count("WARNING"))
        self.assertEqual(4, output.count("BROKER_ID"))
        self.assertEqual(4, output.count("stable federated ID"))

    def test_username_mapper_requires_nonblank_template_for_active_spid_aliases(self):
        providers = [provider(), dict(provider("inactive"), enabled=False)]
        ignored = [
            dict(mapper(), identityProviderAlias="inactive"),
            dict(mapper(), identityProviderMapper="spid-user-attribute-idp-mapper"),
        ]
        realm = {"identityProviders": providers, "identityProviderMappers": ignored}
        self.run_check(0, json.dumps(realm))
        realm["identityProviderMappers"] = [
            mapper(),
            mapper(target="BROKER_ID", template=" "),
            mapper(target="BROKER_USERNAME", template=""),
        ]
        output = self.run_check(1, json.dumps(realm))
        self.assertEqual(3, output.count("missing or blank username template"))
        self.assertIn("checked 1, invalid 1", output)

    def test_warnings_do_not_block_migration(self):
        mappers = [
            attribute(),
            mapper(target="BROKER_ID", template="${ATTRIBUTE." + SECRET + " | lowercase}"),
            mapper(target="BROKER_ID", template="${ATTRIBUTE.fiscalNumber | lowercase}"),
            mapper(target="LOCAL", template="${ATTRIBUTE.email}"),
        ]
        output = self.run_check(
            0,
            json.dumps(
                {
                    "identityProviders": [provider(wantAssertionsEncrypted="true")],
                    "identityProviderMappers": mappers,
                }
            ),
        )
        self.assertEqual(3, output.count("WARNING"))
        self.assertIn("ENC", output)
        self.assertIn("BROKER_ID", output)
        self.assertIn("TINIT-", output)
        self.assertIn("LOCAL", output)
        self.assertIn("FORCE", output)
        self.assertEqual(2, output.count("Missing or blank template attributes prevent login"))

    def test_mapper_warnings_cover_lost_identifiers_and_missing_secondary_attributes(self):
        fiscal = "${ATTRIBUTE.fiscalNumber}"
        company = "${ATTRIBUTE.companyFiscalNumber}"
        alias = "${ALIAS | lowercase}"
        mappers = [
            attribute(),
            mapper(template=fiscal + "-" + company),
            mapper(target="BROKER_ID", template="${ATTRIBUTE.companyFiscalNumber | lowercase}." + fiscal),
            mapper(target="BROKER_ID", template=company + "@" + alias + "." + fiscal),
            mapper(target="BROKER_ID", template=fiscal + "@" + alias + "." + company),
            mapper(target="BROKER_ID", template="${ATTRIBUTE." + SECRET + " | lowercase}@${ALIAS}"),
        ]
        output = self.run_check(
            0, json.dumps({"identityProviders": [provider()], "identityProviderMappers": mappers})
        )
        self.assertEqual(5, output.count("WARNING"))
        self.assertEqual(1, output.count("missing secondary attributes"))
        self.assertEqual(4, output.count("Missing or blank template attributes prevent login"))
        self.assertEqual(3, output.count("personal fiscal number"))
        self.assertEqual(1, output.count("all identifying attributes"))
        self.assertNotIn("companyFiscalNumber", output)

    def test_mapper_warnings_cover_implicit_targets_and_compound_transforms(self):
        compound = "${ATTRIBUTE.fiscalNumber | lowercase}@${ALIAS}"
        mappers = [
            attribute(),
            mapper(template="${ATTRIBUTE.companyFiscalNumber}"),
            mapper(target="BROKER_USERNAME", template="${ATTRIBUTE.companyFiscalNumber}"),
            mapper(target="BROKER_ID", template=compound),
            mapper(target="LOCAL", template=compound, syncMode="FORCE"),
            mapper(target="BROKER_ID", template="${ALIAS}.${ATTRIBUTE.fiscalNumber | lowercase}"),
            mapper(target="BROKER_ID", template="${ATTRIBUTE.fiscalNumber | lowercase }@${ALIAS}"),
            mapper(template="${ATTRIBUTE.fiscalNumber}"),
        ]
        output = self.run_check(
            0, json.dumps({"identityProviders": [provider()], "identityProviderMappers": mappers})
        )
        self.assertEqual(4, output.count("WARNING"))
        self.assertEqual(2, output.count("LOCAL"))
        self.assertEqual(1, output.count("BROKER_USERNAME"))
        self.assertEqual(1, output.count("BROKER_ID"))
        self.assertEqual(2, output.count("transformation"))
        self.assertIn("conflicting IDs", output)
        self.assertNotIn("companyFiscalNumber", output)

    def test_unreadable_or_wrong_export_does_not_echo_input(self):
        for data in (SECRET, json.dumps([{"realm": SECRET}]), json.dumps({"realm": SECRET})):
            self.run_check(2, data)
        self.run_check(2, "", str(DOCS / SECRET))
