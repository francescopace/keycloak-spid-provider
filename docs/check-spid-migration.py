"""Check enabled SPID providers in a single Keycloak realm export, entirely offline."""

import argparse
import json
import re
import sys
from pathlib import Path

LEVELS = tuple(f"https://www.spid.gov.it/SpidL{i}" for i in (1, 2, 3))
FLAGS = (
    "validateSignature",
    "wantAssertionsSigned",
    "wantAuthnRequestsSigned",
    "signSpMetadata",
    "postBindingResponse",
)
TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
INDEX = "attributeConsumingServiceIndex"


def enabled(value):
    return value is True or isinstance(value, str) and value.lower() == "true"


def requested_level(value):
    if not isinstance(value, str):
        return None
    # The admin console can submit one URI directly or as a JSON string.
    for level in LEVELS:
        if value in (level, json.dumps(level)):
            return level
    try:
        refs = json.loads(value)
    except ValueError:
        return None
    if isinstance(refs, list) and len(refs) == 1 and refs[0] in LEVELS:
        return refs[0]
    return None


def empty_declarations(value):
    # SPID uses a class reference. A declaration reference cannot accompany it.
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    if not value.strip():
        return True
    try:
        return json.loads(value) == []
    except ValueError:
        return False


def invalid_fields(config):
    # Mirror SpidIdentityProviderConfig.validateSpid. Certificate validity is checked by Keycloak.
    fields = [name for name in FLAGS if not enabled(config.get(name))]
    cert = config.get("signingCertificate")
    # Java's String.split(",") drops trailing empty entries but keeps internal ones.
    if not isinstance(cert, str) or not all(part.strip() for part in cert.rstrip(",").split(",")):
        fields.append("signingCertificate")
    entity_id = config.get("entityId")
    if entity_id is not None and not isinstance(entity_id, str):
        raise ValueError
    if entity_id and not entity_id.strip():
        fields.append("entityId")
    for field in ("idpEntityId", "singleSignOnServiceUrl", "principalAttribute"):
        value = config.get(field)
        if not isinstance(value, str) or not value.strip():
            fields.append(field)
    if config.get("signatureAlgorithm") not in (None, "RSA_SHA256", "RSA_SHA512"):
        fields.append("signatureAlgorithm")
    if not empty_declarations(config.get("authnContextDeclRefs")):
        fields.append("authnContextDeclRefs")
    if config.get("authnContextComparisonType", "exact") not in ("exact", "minimum"):
        fields.append("authnContextComparisonType")
    level = requested_level(config.get("authnContextClassRefs"))
    if level is None:
        fields.append("authnContextClassRefs")
    elif level in LEVELS[1:] and not enabled(config.get("forceAuthn")):
        fields.append("forceAuthn")
    if config.get("nameIDPolicyFormat") != TRANSIENT:
        fields.append("nameIDPolicyFormat")
    if config.get("principalType") not in ("ATTRIBUTE", "FRIENDLY_ATTRIBUTE"):
        fields.append("principalType")
    if enabled(config.get("artifactBindingResponse")):
        fields.append("artifactBindingResponse")
    if config.get(INDEX) is not None:
        index = str(config[INDEX])
        if not re.fullmatch(r"[0-9]+", index) or int(index) > 65535:
            fields.append(INDEX)
    return fields


def has_service_name(names, default_locale):
    if not isinstance(names, str):
        return False
    # SpidSPMetadataResourceHelper also accepts a plain name in the realm's default locale.
    for item in names.split(","):
        locale, separator, value = item.partition("|")
        if not separator:
            locale, value = default_locale, item
        if locale.strip() and value.strip():
            return True
    return False


def check_attribute_service(alias, config, mappers, default_locale):
    if not has_service_name(config.get("attributeConsumingServiceName"), default_locale):
        print("WARNING", json.dumps(alias), "Set attributeConsumingServiceName for the shared SP metadata.")
    attributes = [
        mapper.get("config", {}).get("attribute.name")
        for mapper in mappers
        if mapper.get("identityProviderAlias") == alias
        and mapper.get("identityProviderMapper") == "spid-user-attribute-idp-mapper"
    ]
    if not attributes:
        print(
            "WARNING",
            json.dumps(alias),
            "Add a SPID Attribute Importer or verify that a custom mapper supplies RequestedAttribute.",
        )
    elif any(not isinstance(name, str) or not name.strip() for name in attributes):
        print("WARNING", json.dumps(alias), "Set attribute.name on each SPID Attribute Importer.")


def check_mapper(alias, config):
    template = config.get("template", "")
    target = config.get("target")
    if target not in ("BROKER_ID", "BROKER_USERNAME"):
        target = "LOCAL"
    if not isinstance(template, str) or not template.strip():
        print("ERROR", json.dumps(alias), target, "missing or blank username template")
        return False
    warnings = []
    if target == "BROKER_ID" and re.search(r"\$\{(?:NAMEID|UUID)(?:\s*\|[^}]*)?\}", template):
        warnings.append("Use a stable federated ID. NAMEID is transient and UUID changes on each login.")
    attributes = {name.strip() for name in re.findall(r"\$\{ATTRIBUTE\.([^}|]+)", template)}
    if attributes - {"fiscalNumber"}:
        warnings.append("The mapper strips a leading TINIT- from alternative attributes.")
        if target == "LOCAL" and "fiscalNumber" in attributes:
            warnings.append("Check usernames with missing secondary attributes, which expand to empty text.")
        else:
            warnings.append("Missing or blank template attributes prevent login.")
    # The old parser could consume another variable as part of a transform name.
    if re.search(r"\$\{[^{}|]+\|\s*[^{}\s]+\}[^{}\s]*\$\{[^{}\s]+\}", template):
        warnings.append("Check the transformation followed by another variable.")
        if target == "BROKER_ID":
            if "fiscalNumber" in attributes:
                warnings.append("Reconcile links if the old ID lost the personal fiscal number.")
            else:
                warnings.append("Verify that the old ID retained all identifying attributes.")
    if warnings:
        if target == "BROKER_ID":
            warnings.append("Verify existing links and resolve conflicting IDs.")
        else:
            warnings.append("Verify usernames, especially with FORCE sync.")
        print("WARNING", json.dumps(alias), target, *warnings)
    return True


def check(realm):
    if not isinstance(realm, dict) or not isinstance(realm.get("identityProviders"), list):
        raise TypeError
    providers = realm["identityProviders"]
    mappers = realm.get("identityProviderMappers", [])
    if not isinstance(mappers, list) or not all(isinstance(item, dict) for item in providers + mappers):
        raise ValueError
    aliases = {}
    invalid = set()
    indices = {}
    entity_ids = {}
    for provider in providers:
        provider_id = provider.get("providerId")
        if provider_id not in ("saml-spid", "spid") or not enabled(provider.get("enabled", True)):
            continue
        alias = provider.get("alias")
        config = provider.get("config", {})
        if (
            not isinstance(alias, str)
            or not alias.strip()
            or alias in aliases
            or not isinstance(config, dict)
        ):
            raise ValueError
        aliases[alias] = config
        fields = invalid_fields(config)
        if fields:
            invalid.add(alias)
            print("ERROR", json.dumps(alias), "missing or invalid", ", ".join(fields))
        if INDEX not in fields:
            indices[alias] = 1 if config.get(INDEX) is None else int(config[INDEX])
        entity_id = config.get("entityId")
        if entity_id and "entityId" not in fields:
            entity_ids[alias] = entity_id
        if config.get(INDEX) is None:
            print(
                "WARNING",
                json.dumps(alias),
                INDEX,
                "defaults to 1. Check the index registered with the IdP.",
            )
        if enabled(config.get("wantAssertionsEncrypted")):
            print(
                "WARNING",
                json.dumps(alias),
                "wantAssertionsEncrypted requires a matching active ENC key",
                "and certificate. Register the updated SP metadata with the IdP.",
            )

    # The realm descriptor publishes a single service shared by all enabled SPID aliases.
    if len(set(indices.values())) > 1:
        invalid.update(indices)
        print("ERROR", INDEX, "must match across enabled SPID aliases", json.dumps(sorted(indices)))

    # The realm issuer used for an omitted SP entity ID depends on the public server URL.
    if len(set(entity_ids.values())) > 1:
        invalid.update(entity_ids)
        print("ERROR entityId must match across enabled SPID aliases", json.dumps(sorted(entity_ids)))
    implicit = {alias for alias, config in aliases.items() if not config.get("entityId")}
    if entity_ids and implicit:
        print(
            "WARNING entityId defaults to the realm issuer for",
            json.dumps(sorted(implicit)),
            "Verify it matches the explicit SP entity ID.",
        )

    if aliases:
        first = min(aliases)
        locale = realm.get("defaultLocale")
        check_attribute_service(first, aliases[first], mappers, "en" if locale is None else locale)

    for mapper in mappers:
        alias = mapper.get("identityProviderAlias")
        if mapper.get("identityProviderMapper") != "spid-saml-username-idp-mapper" or alias not in aliases:
            continue
        if not check_mapper(alias, mapper.get("config", {})):
            invalid.add(alias)
    print(f"Enabled SPID providers checked {len(aliases)}, invalid {len(invalid)}")
    return 1 if invalid else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", default="-", help="Realm export JSON, or - for stdin (default)")
    args = parser.parse_args()
    try:
        data = sys.stdin.buffer.read() if args.file == "-" else Path(args.file).read_bytes()
        return check(json.loads(data))
    except (OSError, ValueError, RecursionError, TypeError, AttributeError):
        # Never echo the input, exception details, file name or arbitrary configuration values.
        print(
            "ERROR Expected a readable single realm export with an identityProviders list.", file=sys.stderr
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
