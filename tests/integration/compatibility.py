"""Exercise REST import, signed SPID errors and encrypted login in a mixed RHBK 24 realm."""

import base64
import json
import subprocess
import xml.etree.ElementTree as ET

from check import (
    Browser,
    admin_headers,
    check_aggregate_endpoints,
    check_instance,
    check_session,
    exchange_code,
    import_config,
    require,
)
from conformance import MOCK, REDIRECT, begin, descriptors, generate
from realm import (
    ALIAS,
    ENCRYPTED_ALIAS,
    EXISTING_USER_ID,
    IMPORTED,
    MIGRATION,
    PROVIDER,
    PUBLIC,
    VALIDATOR,
)

ADMIN = "http://localhost:18082/admin/realms/"
INDEX = "attributeConsumingServiceIndex"


def encryption_certificates(metadata):
    return {
        "".join(cert.text.split())
        for cert in metadata.findall(".//{*}KeyDescriptor[@use='encryption']//{*}X509Certificate")
    }


def save_config(admin, headers, instance, provider):
    admin.visit(
        instance,
        json.dumps(provider).encode(),
        {**headers, "Content-Type": "application/json"},
        expected_status=(204,),
        method="PUT",
    )


def check_imported_settings():
    # Keep the validator's catalog realms untouched while exercising the full REST import path.
    admin = Browser()
    headers = admin_headers(admin)
    instance = ADMIN + "imported/identity-provider/instances/" + ALIAS
    provider = check_instance(admin, headers, instance, PROVIDER)
    imported = import_config(admin, headers, VALIDATOR + "/metadata.xml")
    # RHBK 24 imports the IdP endpoints and certificates. Supply the SP settings
    # (including the requested level and service index) from the test realm.
    for index in ("1", "0"):
        config = {**provider["config"], **imported, INDEX: index}
        save_config(admin, headers, instance, {**provider, "config": config})
        browser = Browser()
        metadata = ET.fromstring(browser.visit(IMPORTED + "/spid-sp-metadata").body)
        service_index = metadata.find(".//{*}AttributeConsumingService").get("index")
        request, _, _ = begin(browser, IMPORTED)
        xml = ET.fromstring(base64.b64decode(request["SAMLRequest"]))
        require(
            service_index == xml.get("AttributeConsumingServiceIndex") == index,
            "SP metadata and AuthnRequest disagree on the attribute service index",
        )
        require(xml.get("ForceAuthn") == "true", "Expected forced authentication for L2")
        require(xml.find("{*}Signature") is not None, "Unsigned AuthnRequest after import")
        if index == "1":
            result = descriptors(IMPORTED, "spid-sp-public")
            require(result["ok"], "AgID rejected REST-imported provider metadata or AuthnRequest")
            headers = admin_headers(admin)
    print("OK  AgID checks after REST import, including service indices 1 and 0")


def encrypted_response(browser, request):
    endpoint = MIGRATION + "/broker/" + ENCRYPTED_ALIAS + "/endpoint"
    aggregate = ET.fromstring(browser.visit(MIGRATION + "/spid-sp-metadata").body)
    encrypted = ET.fromstring(browser.visit(endpoint + "/descriptor").body)
    ordinary = ET.fromstring(browser.visit(MIGRATION + "/broker/" + ALIAS + "/endpoint/descriptor").body)
    require(aggregate.find("{*}Signature") is not None, "Unsigned aggregate metadata")
    check_aggregate_endpoints(aggregate, MIGRATION)
    certificates = encryption_certificates(aggregate)
    require(not encryption_certificates(ordinary), "First provider unexpectedly requires encryption")
    require(certificates and certificates == encryption_certificates(encrypted), "Missing encryption key")

    response = generate(browser, MIGRATION, request, "1-NS", sign=False)
    fixture = {
        "response": base64.b64decode(response["SAMLResponse"]).decode(),
        "certificate": min(certificates),
    }
    response["SAMLResponse"] = subprocess.run(
        [MOCK, "encrypted-fixture"],
        input=json.dumps(fixture),
        text=True,
        stdout=subprocess.PIPE,
        timeout=30,
        check=True,
    ).stdout.strip()
    xml = ET.fromstring(base64.b64decode(response["SAMLResponse"]))
    require(xml.find("{*}Signature") is not None, "Unsigned response")
    require(
        xml.find("{*}EncryptedAssertion") is not None and xml.find("{*}Assertion") is None,
        "Expected an encrypted assertion",
    )
    return response


def encrypted_login():
    browser = Browser()
    request, state, verifier = begin(browser, MIGRATION, alias=ENCRYPTED_ALIAS)
    response = encrypted_response(browser, request)
    page = browser.visit(MIGRATION + "/broker/" + ENCRYPTED_ALIAS + "/endpoint", response)
    token = exchange_code(browser, MIGRATION, REDIRECT, page, state, verifier)
    profile = browser.visit(
        MIGRATION + "/protocol/openid-connect/userinfo",
        headers={"Authorization": "Bearer " + token["access_token"]},
    )
    return json.loads(profile.body)


def check_unknown_status():
    for realm, translation in (
        (PUBLIC, b"The SPID provider could not complete sign-in"),
        (MIGRATION, b"Il gestore SPID non ha completato"),
    ):
        browser = Browser()
        request, _, _ = begin(browser, realm)
        response = generate(browser, realm, request, "111", sign=False)
        response["SAMLResponse"] = subprocess.run(
            [MOCK, "status-fixture"],
            input=base64.b64decode(response["SAMLResponse"]),
            stdout=subprocess.PIPE,
            check=True,
            timeout=30,
        ).stdout.decode()
        xml = ET.fromstring(base64.b64decode(response["SAMLResponse"]))
        require(xml.find("{*}Signature") is not None, "Unsigned error response")
        require(xml.findtext(".//{*}StatusMessage") == "ErrorCode nr999", "Unexpected status fixture")
        page = browser.visit(realm + "/broker/" + ALIAS + "/endpoint", response, expected_status=(200, 400))
        require(translation in page.body, "Missing localized SPID fallback")
        require(b"SpidFault_" not in page.body and b"nr999" not in page.body, "Exposed an unknown SPID code")
        check_session(browser, realm, REDIRECT, active=False)
    print("OK  unknown SPID status localized in English and Italian without opening a session")


def check_encrypted_login():
    user = encrypted_login()
    require(user["sub"] == EXISTING_USER_ID, "Lost the previous compound BROKER_ID link")
    require(user["preferred_username"] == "company01", "FORCE renamed the existing account")
    admin = Browser()
    headers = admin_headers(admin)
    users = ADMIN + "migration/users"
    require(json.loads(admin.visit(users + "/count", headers=headers).body) == 1, "Duplicate local user")
    links = json.loads(
        admin.visit(users + "/" + EXISTING_USER_ID + "/federated-identity", headers=headers).body
    )
    require(len(links) == 1 and links[0]["userId"] == "COMPANY01", "Unexpected federated ID change")
    require(links[0]["identityProvider"] == ENCRYPTED_ALIAS, "Changed the existing federated alias")
    require(links[0]["userName"] == r"sales$team\west", "Broker username lost literal characters")
    print("OK  encrypted saml-spid login, stable BROKER_ID, unchanged FORCE and literal broker usernames")


if __name__ == "__main__":
    check_imported_settings()
    check_unknown_status()
    check_encrypted_login()
    check_encrypted_login()
