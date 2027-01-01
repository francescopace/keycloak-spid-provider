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


def test_profile():
    # Keep local email optional. SPID email and tax ID belong to the broker.
    attributes = []
    for name in ("username", "email", "firstName", "lastName", "spid-fiscalNumber", "spid-email"):
        edit = ["admin"] if name.startswith("spid-") else ["admin", "user"]
        attributes.append({"name": name, "permissions": {"view": ["admin", "user"], "edit": edit}})
    return {
        "org.keycloak.userprofile.UserProfileProvider": [
            {
                "providerId": "declarative-user-profile",
                "config": {"kc.user.profile.config": [json.dumps({"attributes": attributes})]},
            }
        ]
    }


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
    # Reuse the shipped provider and mappers, without the historical realm's
    # credentials, component UUIDs or automatic account linking flow.
    source = json.loads(template.read_text())
    aliases = [ALIAS, ENCRYPTED_ALIAS] if realm in (REALM, MIGRATION) else [ALIAS]
    providers = []
    for alias in aliases:
        base = next(p for p in source["identityProviders"] if p["alias"] == alias)
        providers.append(
            {
                "alias": alias,
                "displayName": base["displayName"],
                "providerId": LEGACY_PROVIDER if realm == REALM else base["providerId"],
                "enabled": True,
                "trustEmail": False,
                "storeToken": False,
                "config": base["config"],
            }
        )
    example = {
        "enabled": True,
        "sslRequired": "external",
        "internationalizationEnabled": True,
        "supportedLocales": ["it", "en"],
        "components": test_profile(),
        "identityProviders": providers,
        "identityProviderMappers": [
            {key: value for key, value in mapper.items() if key != "id"}
            for mapper in source["identityProviderMappers"]
            if mapper["identityProviderAlias"] in aliases
        ],
    }
    idp = providers[0]
    idp["config"].pop("otherContactVatNumber", None)
    idp["config"].update(
        entityId=realm,
        idpEntityId=issuer,
        signingCertificate="".join(cert.text.split()),
        singleSignOnServiceUrl=issuer + "/samlsso",
        singleLogoutServiceUrl=issuer + "/samlsso",
        organizationUrls="it|" + realm,
        organizationDisplayNames="it|Servizi online",
        organizationNames="it|Servizi online",
        attributeConsumingServiceName="it|Servizi online,en|Online services",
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
        idp["config"].pop("otherContactIpaCode")
        idp["config"].update(
            otherContactIsSpPrivate="true",
            otherContactVatNumber="IT00000000000",
            otherContactFiscalCode="00000000000",
            billingContactCompany="Servizi online",
            billingContactEmail="billing@example.org",
            billingIdPaese="IT",
            billingIdCodice="00000000000",
            billingAnagraficaDenominazione="Servizi online",
            billingSedeIndirizzo="Via Esempio",
            billingSedeCap="00100",
            billingSedeComune="Roma",
            billingSedeNazione="IT",
            authnContextClassRefs='["https://www.spid.gov.it/SpidL1"]',
            authnContextClassRef="https://www.spid.gov.it/SpidL1",
            forceAuthn="false",
        )
    if realm in (REALM, MIGRATION):
        # Two demo aliases allow reauthentication with the first IdP when linking the second.
        # In the migration realm only the second alias requires encryption.
        idp["config"]["wantAssertionsEncrypted"] = "false"
        second = providers[1]
        second["config"] = dict(idp["config"])
    if realm == MIGRATION:
        # Keep the first alias on its original factory. The encrypted alias uses
        # the new factory with a federated link created before the upgrade.
        idp["providerId"] = LEGACY_PROVIDER
        second["config"]["wantAssertionsEncrypted"] = "true"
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
