"""Use the published SP certificate and an existing, custom BROKER_ID link."""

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
from conformance import LEVELS, MOCK, REDIRECT, begin, descriptors, generate
from realm import (
    ALIAS,
    ENCRYPTED_ALIAS,
    EXISTING_USER_ID,
    IMPORTED,
    LEGACY_PROVIDER,
    MIGRATION,
    PRIVATE,
    PROVIDER,
    PUBLIC,
    VALIDATOR,
)

ADMIN = "http://localhost:18082/admin/realms/"
INDEX = "attributeConsumingServiceIndex"
PARTIAL = "${ATTRIBUTE.fiscalNumber}-${ATTRIBUTE.companyFiscalNumber}"


def encryption_certificates(metadata):
    return {
        "".join(cert.text.split())
        for cert in metadata.findall(".//{*}KeyDescriptor[@use='encryption']//{*}X509Certificate")
    }


def reject_legacy_settings(provider_id):
    browser = Browser()
    headers = admin_headers(browser)
    instances = ADMIN + "migration/identity-provider/instances"
    config = json.loads(browser.visit(instances + "/" + ALIAS, headers=headers).body)["config"]
    cert = config["signingCertificate"]
    for key, value, reason in (
        ("signingCertificate", f", {cert},", b"signingCertificate"),
        ("signingCertificate", f"{cert},,{cert}", b"signingCertificate"),
        ("signingCertificate", f"{cert},  ,{cert}", b"signingCertificate"),
        ("entityId", "  ", b"entityId"),
        ("singleSignOnServiceUrl", None, b"singleSignOnServiceUrl"),
        ("singleSignOnServiceUrl", "  ", b"singleSignOnServiceUrl"),
        ("signatureAlgorithm", "RSA_SHA1", b"signatureAlgorithm"),
        ("authnContextComparisonType", "better", b"exact or minimum"),
        ("authnContextComparisonType", "maximum", b"exact or minimum"),
        ("authnContextClassRefs", json.dumps([LEVELS + "2", LEVELS + "3"]), b"exactly one"),
        ("authnContextDeclRefs", json.dumps(["urn:example:custom"]), b"authnContextDeclRefs"),
        ("forceAuthn", None, b"ForceAuthn"),
        ("nameIDPolicyFormat", None, b"transient NameID"),
        ("nameIDPolicyFormat", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", b"transient NameID"),
        ("principalType", None, b"SUBJECT"),
        ("principalAttribute", None, b"principal attribute"),
        ("principalAttribute", "  ", b"principal attribute"),
        ("signSpMetadata", "false", b"signed service provider metadata"),
        ("postBindingResponse", "false", b"HTTP POST"),
    ):
        invalid = dict(config)
        if value is None:
            invalid.pop(key)
        else:
            invalid[key] = value
        candidate = {"providerId": provider_id, "alias": "legacy", "enabled": True, "config": invalid}
        error = browser.visit(
            instances,
            json.dumps(candidate).encode(),
            {**headers, "Content-Type": "application/json"},
            expected_status=(400,),
        )
        require(reason in error.body, f"Unexpected legacy IdP validation error for {key}")
    print(
        f"OK  {provider_id} rejects invalid SP ID, certificates, SSO, context, principal, signatures and bindings"
    )


def save_config(admin, headers, instance, provider):
    admin.visit(
        instance,
        json.dumps(provider).encode(),
        {**headers, "Content-Type": "application/json"},
        expected_status=(204,),
        method="PUT",
    )


def check_incomplete_metadata():
    # This realm is isolated from the response catalog. Save the provider before its mappers are ready.
    admin = Browser()
    headers = admin_headers(admin)
    instance = ADMIN + "imported/identity-provider/instances/" + ALIAS
    provider = check_instance(admin, headers, instance, PROVIDER)
    url = instance + "/mappers"
    attributes = [
        mapper
        for mapper in json.loads(admin.visit(url, headers=headers).body)
        if mapper["identityProviderMapper"] == "spid-user-attribute-idp-mapper"
    ]
    require(attributes, "Expected SPID attribute mappers")
    endpoints = (IMPORTED + "/spid-sp-metadata", IMPORTED + "/broker/" + ALIAS + "/endpoint/descriptor")

    def expect_incomplete():
        for endpoint in endpoints:
            page = Browser().visit(endpoint, expected_status=(503,))
            require(page.body == b"Invalid SPID configuration", "Unexpected descriptor error")

    config = dict(provider["config"])
    del config["attributeConsumingServiceName"]
    save_config(admin, headers, instance, {**provider, "config": config})
    expect_incomplete()
    save_config(admin, headers, instance, provider)

    def add_mapper(mapper):
        body = {k: v for k, v in mapper.items() if k != "id"}
        admin.visit(
            url,
            json.dumps(body).encode(),
            {**headers, "Content-Type": "application/json"},
            expected_status=(201,),
        )

    for mapper in attributes:
        admin.visit(url + "/" + mapper["id"], headers=headers, method="DELETE", expected_status=(204,))
    expect_incomplete()
    config = dict(attributes[0]["config"])
    config["attribute.friendly.name"] = config.pop("attribute.name")
    add_mapper({**attributes[0], "config": config})
    expect_incomplete()
    # Restore a valid service. The next test checks the repaired metadata against AgID.
    saved = json.loads(admin.visit(url, headers=headers).body)
    new_id = next(m["id"] for m in saved if m["name"] == attributes[0]["name"])
    save_config(admin, headers, url + "/" + new_id, {**attributes[0], "id": new_id})
    for mapper in attributes[1:]:
        add_mapper(mapper)
    for endpoint in endpoints:
        doc = ET.fromstring(Browser().visit(endpoint).body)
        require(doc.find("{*}Signature") is not None, "Missing signature after repairing the service")
    print("OK  both metadata endpoints reject incomplete attribute services and recover after repair")


def check_imported_settings():
    # Keep the validator's catalog realms untouched while exercising the full REST import path.
    admin = Browser()
    headers = admin_headers(admin)
    instance = ADMIN + "imported/identity-provider/instances/" + ALIAS
    provider = json.loads(admin.visit(instance, headers=headers).body)
    imported = import_config(admin, headers, VALIDATOR + "/metadata.xml")
    require(imported.get(INDEX) == "1", "REST import did not set the attribute service index")
    # Retain only the SP-specific fields, never an index or ForceAuthn from the template.
    service = {
        key: value
        for key, value in provider["config"].items()
        if key.startswith(("entityId", "organization", "otherContact", "attributeConsumingServiceName"))
    }
    for index in ("1", None, "0"):
        config = {**service, **imported}
        if index is None:
            del config[INDEX]
        elif index == "0":
            config[INDEX] = index
        save_config(admin, headers, instance, {**provider, "config": config})
        browser = Browser()
        metadata = ET.fromstring(browser.visit(IMPORTED + "/spid-sp-metadata").body)
        service_index = metadata.find(".//{*}AttributeConsumingService").get("index")
        request, _, _ = begin(browser, IMPORTED)
        xml = ET.fromstring(base64.b64decode(request["SAMLRequest"]))
        require(
            service_index == xml.get("AttributeConsumingServiceIndex") == (index or "1"),
            "SP metadata and AuthnRequest disagree on the attribute service index",
        )
        require(xml.get("ForceAuthn") == "true", "Expected forced authentication for L2")
        require(xml.find("{*}Signature") is not None, "Unsigned AuthnRequest after import")
        if index == "1":
            result = descriptors(IMPORTED, "spid-sp-public")
            require(result["ok"], "AgID rejected REST-imported provider metadata or AuthnRequest")
            headers = admin_headers(admin)
    print("OK  AgID checks after REST import, including default, missing and explicit zero index checks")


def check_aggregate_settings():
    admin = Browser()
    headers = admin_headers(admin)
    instances = ADMIN + "migration/identity-provider/instances/"
    metadata = MIGRATION + "/spid-sp-metadata"
    original = {
        alias: check_instance(admin, headers, instances + alias, provider_id)
        for alias, provider_id in ((ALIAS, LEGACY_PROVIDER), (ENCRYPTED_ALIAS, PROVIDER))
    }

    def configure(alias, index, entity_id=MIGRATION):
        provider = original[alias]
        config = dict(provider["config"], authnContextComparisonType="minimum", authnContextDeclRefs="[]")
        for field, value in ((INDEX, index), ("entityId", entity_id)):
            if value is None:
                config.pop(field, None)
            else:
                config[field] = value
        save_config(admin, headers, instances + alias, {**provider, "config": config})

    def expect_unavailable():
        error = Browser().visit(metadata, expected_status=(503,))
        require(b"Invalid SPID configuration" in error.body, "Unexpected metadata error")

    try:
        # A missing index defaults to 1, even if the first alias publishes a different service.
        for first, second in (("1", "7"), ("7", None)):
            configure(ALIAS, first)
            configure(ENCRYPTED_ALIAS, second)
            expect_unavailable()

        # Matching indexes alone are insufficient when the request uses a different issuer.
        other = MIGRATION + "-other"
        configure(ALIAS, "7")
        configure(ENCRYPTED_ALIAS, "7", other)
        expect_unavailable()
        single = Browser().visit(MIGRATION + "/broker/" + ENCRYPTED_ALIAS + "/endpoint/descriptor")
        require(ET.fromstring(single.body).get("entityID") == other, "Lost individual SP descriptor")

        # The second alias defaults to the realm issuer, equal to the first alias's explicit SP ID.
        configure(ENCRYPTED_ALIAS, "7", None)
        aggregate = ET.fromstring(Browser().visit(metadata).body)
        require(aggregate.get("entityID") == MIGRATION, "Incorrect aggregate SP entity ID")
        check_aggregate_endpoints(aggregate, MIGRATION)
        indices = [s.get("index") for s in aggregate.findall(".//{*}AttributeConsumingService")]
        require(indices == ["7"], "Expected one shared attribute service at index 7")
        result = descriptors(MIGRATION, "spid-sp-public", alias=ENCRYPTED_ALIAS, comparison="minimum")
        require(result["ok"], "AgID rejected the second alias with a shared service and minimum L2")
    finally:
        headers = admin_headers(admin)
        for alias, provider in original.items():
            save_config(admin, headers, instances + alias, provider)
    print("OK  mixed spid and saml-spid aliases share ACS order, SP ID and index with AgID minimum L2")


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


def login(alias, expected_error=None):
    browser = Browser()
    request, state, verifier = begin(browser, MIGRATION, alias=alias)
    if alias == ENCRYPTED_ALIAS:
        response = encrypted_response(browser, request)
    else:
        response = generate(browser, MIGRATION, request, "1-NS")
    page = browser.visit(MIGRATION + "/broker/" + alias + "/endpoint", response, expected_status=(200, 400))
    if expected_error:
        require(expected_error in page.body and b"SpidMapper_" not in page.body, "Missing mapper error")
        check_session(browser, MIGRATION, REDIRECT, active=False)
        return None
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
    user = login(ENCRYPTED_ALIAS)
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


def change_template(alias, target, template, sync="INHERIT"):
    admin = Browser()
    headers = admin_headers(admin)
    url = ADMIN + "migration/identity-provider/instances/" + alias + "/mappers"
    mappers = json.loads(admin.visit(url, headers=headers).body)
    mapper = next(m for m in mappers if m["config"].get("target") == target)
    mapper["config"].update(template=template, syncMode=sync)
    save_config(admin, headers, url + "/" + mapper["id"], mapper)


def linked_users():
    admin = Browser()
    headers = admin_headers(admin)
    users = ADMIN + "migration/users"
    result = {}
    for user in json.loads(admin.visit(users, headers=headers).body):
        links = admin.visit(users + "/" + user["id"] + "/federated-identity", headers=headers)
        result[user["id"]] = {(link["identityProvider"], link["userId"]) for link in json.loads(links.body)}
    return result


def check_first_login_with_partial_template():
    admin = Browser()
    headers = admin_headers(admin)
    instance = ADMIN + "migration/identity-provider/instances/" + ALIAS
    provider = json.loads(admin.visit(instance, headers=headers).body)
    cert = provider["config"]["signingCertificate"]
    provider["config"].update(signingCertificate=f" {cert}, {cert},", authnContextDeclRefs="  ")
    save_config(admin, headers, instance, provider)
    saved = check_instance(admin, headers, instance, LEGACY_PROVIDER)["config"]
    require(saved.get("authnContextDeclRefs") == "[]", "Blank declaration references were not normalized")

    require(set(linked_users()) == {EXISTING_USER_ID}, "Expected only the pre-existing encrypted account")
    change_template(ALIAS, "LOCAL", PARTIAL, "FORCE")
    first = login(ALIAS)
    require(
        first["preferred_username"].endswith("-"), "Expected the missing company value to expand to empty"
    )
    links = linked_users()
    require(len(links) == 2 and first["sub"] != EXISTING_USER_ID, "Expected two separate accounts")
    require({alias for alias, _ in links[first["sub"]]} == {ALIAS}, "Missing first SPID link")
    repeat = login(ALIAS)
    require(repeat["sub"] == first["sub"], "Lost the link created on first login")
    require(repeat["preferred_username"] == first["preferred_username"], "FORCE changed a partial username")
    require(linked_users() == links, "First login with a partial template changed account links on repeat")
    print("OK  first and repeat FORCE logins with a partial username and a valid certificate list")
    return first


def check_mapper_migration():
    partial_user = check_first_login_with_partial_template()
    # A complete template must still update the same account under FORCE.
    change_template(ALIAS, "LOCAL", "${ATTRIBUTE.fiscalNumber}", "FORCE")
    first = login(ALIAS)
    require(first["sub"] == partial_user["sub"], "Lost the original account after completing the template")
    require(first["preferred_username"] + "-" == partial_user["preferred_username"], "FORCE did not update")
    links = linked_users()
    # The old parser retained fiscalNumber@alias but swallowed the name after the transform.
    change_template(ALIAS, "BROKER_ID", "${ATTRIBUTE.fiscalNumber}@${ALIAS | lowercase}.${ATTRIBUTE.name}")
    for mode in ("IMPORT", "FORCE"):
        change_template(ALIAS, "LOCAL", PARTIAL, mode)
        repeat = login(ALIAS)
        require(repeat["sub"] == first["sub"], "Lost the key before the alias transform")
        require(repeat["preferred_username"] == first["preferred_username"], "Partial username persisted")
    require(linked_users() == links, "Unexpected account change with an optional attribute missing")
    print("OK  preserved fiscal number before alias transform and stable LOCAL username on IMPORT and FORCE")

    # A broken mapper imported from an older realm must fail with a localized error.
    change_template(ALIAS, "LOCAL", "  ")
    login(ALIAS, b"Configurazione SPID incompleta")
    change_template(ALIAS, "LOCAL", PARTIAL, "FORCE")

    # The same missing company attribute is mandatory for a federated ID.
    change_template(ALIAS, "BROKER_ID", PARTIAL)
    login(ALIAS, b"Mancano dati necessari")
    ambiguous = b"Impossibile verificare il collegamento SPID"
    change_template(
        ENCRYPTED_ALIAS, "BROKER_ID", "${ATTRIBUTE.companyFiscalNumber | lowercase}.${ATTRIBUTE.fiscalNumber}"
    )
    login(ENCRYPTED_ALIAS, ambiguous)
    require(linked_users() == links, "A rejected identifier changed a federated link")
    print("OK  rejected blank template, missing broker attribute and legacy company key without personal ID")

    # Both versions of the company key now exist on different users of the disposable realm.
    change_template(ENCRYPTED_ALIAS, "BROKER_ID", "${ATTRIBUTE.companyFiscalNumber | lowercase}@${ALIAS}")
    admin = Browser()
    key = "company01@" + ENCRYPTED_ALIAS
    link = {"identityProvider": ENCRYPTED_ALIAS, "userId": key, "userName": "conflict"}
    admin.visit(
        ADMIN + "migration/users/" + first["sub"] + "/federated-identity/" + ENCRYPTED_ALIAS,
        json.dumps(link).encode(),
        {**admin_headers(admin), "Content-Type": "application/json"},
        expected_status=(204,),
    )
    links[first["sub"]].add((ENCRYPTED_ALIAS, key))
    login(ENCRYPTED_ALIAS, ambiguous)
    require(linked_users() == links, "Conflicting federated links were changed")
    print("OK  rejected conflicting keys without opening a session or changing either account")


if __name__ == "__main__":
    # Confirm the public and private AgID catalog realms use the new factory on the server.
    admin = Browser()
    headers = admin_headers(admin)
    for realm in (PUBLIC, PRIVATE):
        check_instance(
            admin,
            headers,
            ADMIN + realm.rsplit("/", 1)[1] + "/identity-provider/instances/" + ALIAS,
            PROVIDER,
        )
    for provider_id in (LEGACY_PROVIDER, PROVIDER):
        reject_legacy_settings(provider_id)
    check_incomplete_metadata()
    check_imported_settings()
    check_aggregate_settings()
    check_unknown_status()
    check_encrypted_login()
    check_encrypted_login()
    check_mapper_migration()
