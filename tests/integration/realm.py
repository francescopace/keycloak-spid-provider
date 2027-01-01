"""Generate an isolated realm using the running demo IdP's signing certificate."""

import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

REALM = "http://localhost:18082/realms/spid"
VALIDATOR = "https://localhost:18443"
DEMO = VALIDATOR + "/demo"
HTTPS = "https://localhost:18444"
PUBLIC = HTTPS + "/realms/agid"
PRIVATE = HTTPS + "/realms/agid-l1"
MIGRATION = HTTPS + "/realms/migration"
IMPORTED = HTTPS + "/realms/imported"
ENCRYPTED_ALIAS = "timid"
EXISTING_USER_ID = "81a79067-5149-4aea-a040-2bb68999ea2f"
ALIAS = "spidtestidp"
PROVIDER = "saml-spid"
LEGACY_PROVIDER = "spid"
CLIENT = "spid-integration"
REDIRECT = "http://localhost:18082/callback"


def build_realm(metadata, realm=REALM):
    validator = realm != REALM
    private = realm == PRIVATE
    issuer = VALIDATOR if validator else DEMO
    redirect = HTTPS + "/callback" if validator else REDIRECT
    descriptor = ET.parse(metadata).getroot()
    if descriptor.get("entityID") != issuer:
        raise ValueError("Unexpected IdP")
    cert = descriptor.find(".//{*}KeyDescriptor[@use='signing']//{*}X509Certificate")
    template = Path(__file__).resolve().parents[2] / "docs/template-realm/realm-export.json"
    example = json.loads(template.read_text())
    idp = next(p for p in example["identityProviders"] if p["alias"] == ALIAS)
    if realm == REALM:
        # The demo represents an existing realm, including its disabled providers.
        for provider in example["identityProviders"]:
            if provider["providerId"] == PROVIDER:
                provider["providerId"] = LEGACY_PROVIDER
    idp["enabled"] = True
    idp["config"].update(
        entityId=realm,
        idpEntityId=issuer,
        signingCertificate="".join(cert.text.split()),
        singleSignOnServiceUrl=issuer + "/samlsso",
        singleLogoutServiceUrl=issuer + "/samlsso",
        organizationUrls="it|" + realm,
        otherContactCompany="Servizi online",
        otherContactPhone="+39061234567",
        otherContactEmail="test@example.org",
        otherContactIpaCode="test01",
        forceAuthn="true",
        authnContextComparisonType="exact",
    )
    if validator:
        # The validator's catalog follows Redirect. Keep the template's POST binding for the demo.
        idp["config"]["postBindingLogout"] = "false"
    if private:
        # The validator maps case 1 to 1-NS for L2/L3. Use a separate L1 SP for case 1.
        private_example = next(p for p in example["identityProviders"] if p["alias"] == "privatespid")
        idp["config"].pop("otherContactIpaCode")
        idp["config"].update(
            {k: v for k, v in private_example["config"].items() if k.startswith(("otherContact", "billing"))},
            authnContextClassRefs='["https://www.spid.gov.it/SpidL1"]',
            forceAuthn="false",
        )
    if realm in (REALM, MIGRATION):
        # Two demo aliases allow reauthentication with the first IdP when linking the second.
        # In the migration realm only the second alias requires encryption.
        idp["config"]["wantAssertionsEncrypted"] = "false"
        second = next(p for p in example["identityProviders"] if p["alias"] == ENCRYPTED_ALIAS)
        second["enabled"] = True
        second["config"] = dict(idp["config"])
    if realm == MIGRATION:
        # Keep the first alias on its original factory. The encrypted alias uses
        # the new factory with a federated link created before the upgrade.
        idp["providerId"] = LEGACY_PROVIDER
        second["config"]["wantAssertionsEncrypted"] = "true"
        # A first login on the ordinary alias seeds the key used before the alias transform changed.
        example["identityProviderMappers"].append(
            {
                "name": "Personal ID",
                "identityProviderAlias": ALIAS,
                "identityProviderMapper": "spid-saml-username-idp-mapper",
                "config": {
                    "target": "BROKER_ID",
                    "syncMode": "INHERIT",
                    "template": "${ATTRIBUTE.fiscalNumber}@${ALIAS}",
                },
            }
        )
        # The old parser consumed the alias with the transform. Its prefix-free key was COMPANY01.
        mapper = next(
            m
            for m in example["identityProviderMappers"]
            if m["identityProviderAlias"] == ENCRYPTED_ALIAS
            and m["identityProviderMapper"] == "spid-saml-username-idp-mapper"
        )
        mapper["config"].update(
            target="BROKER_ID", template="${ATTRIBUTE.companyFiscalNumber | lowercase}@${ALIAS}"
        )
        example["identityProviderMappers"].append(
            {
                **mapper,
                "name": "Company username",
                "config": {
                    "target": "LOCAL",
                    "syncMode": "FORCE",
                    "template": "${ATTRIBUTE.companyFiscalNumber}",
                },
            }
        )
        example["identityProviderMappers"].append(
            {
                **mapper,
                "name": "Literal broker username",
                "config": {
                    "target": "BROKER_USERNAME",
                    "syncMode": "INHERIT",
                    "template": "${ATTRIBUTE.department | lowercase}",
                },
            }
        )
        example["users"] = [
            {
                "id": EXISTING_USER_ID,
                "username": "company01",
                "enabled": True,
                "firstName": "Legacy",
                "lastName": "Company",
                "federatedIdentities": [
                    {
                        "identityProvider": ENCRYPTED_ALIAS,
                        "userId": "COMPANY01",
                        "userName": "legacy-company",
                    }
                ],
            }
        ]
    return {
        **example,
        "realm": realm.rsplit("/", 1)[1],
        "loginTheme": "keycloak-spid-only",
        "defaultLocale": "en" if realm == PUBLIC else "it",
        "clients": [
            {
                "clientId": CLIENT,
                "publicClient": True,
                "protocol": "openid-connect",
                "standardFlowEnabled": True,
                "directAccessGrantsEnabled": False,
                "redirectUris": [redirect],
                "attributes": {"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": redirect},
            }
        ],
    }


if __name__ == "__main__":
    realm = {
        "spid": REALM,
        "agid": PUBLIC,
        "agid-l1": PRIVATE,
        "migration": MIGRATION,
        "imported": IMPORTED,
    }[sys.argv[1] if len(sys.argv) > 1 else "spid"]
    json.dump(build_realm(sys.stdin, realm), sys.stdout, indent=2)
