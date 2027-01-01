"""Run in the SPID SAML Check image. Read one signed SP metadata / HTTP-POST exchange from stdin."""

import base64
import html
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from xml.etree import ElementTree as ET

import xmlschema
from spid_sp_test import BASE_DIR, __version__

PUBLIC = "spid-sp-public"
PRIVATE = "spid-sp-private"
SCHEMAS = BASE_DIR / "xsd"


def method(row):
    # On parse errors the CLI can put the entire request in its method field.
    name = row["method"]
    return name if re.fullmatch(r"[\w.-]+", name or "") else "unclassified"


def issue(row):
    # The validator's value/traceback fields may include XML, certificates and RelayState.
    # Return the rule only. A few rules interpolate the actual company or XML in their title.
    title = str(row["test"]).partition("\n")[0]
    title = re.sub(r"->.*?<-", "[redacted]", title)
    title = re.sub(r"file://\S+", "[file]", title)
    if "<" in title or "{" in title or "@" in title:
        title = "Invalid XML or metadata fields"
    return {"method": method(row), "ids": row["test_id"], "rule": title[:240]}


def summary(rows):
    results = Counter(row["result"] for row in rows)
    if results.keys() - {"success", "failure", "warning"}:
        raise ValueError("Unexpected validator result")
    return {
        "total": len(rows),
        "passed": results["success"],
        "failed": results["failure"],
        "warnings": results["warning"],
        "skipped": 0,
        "failures": [issue(row) for row in rows if row["result"] == "failure"],
        "advisories": [issue(row) for row in rows if row["result"] == "warning"],
        "details": Counter(method(row).split(".")[-1] for row in rows),
    }


def run_checks(directory, data, profile, mode):
    # Same command as server/lib/utils.js, with both local files in a private directory.
    report = directory / (mode + ".json")
    cmd = [
        "spid_sp_test",
        "--metadata-url",
        (directory / "sp-metadata.xml").as_uri(),
        "--authn-url",
        (directory / "authn-request.dump").as_uri(),
        "--profile",
        profile,
        "--debug",
        "ERROR",
        "-rf",
        "json",
        "-o",
        str(report),
    ]
    if mode == "extra":
        cmd.append("--extra")
    proc = subprocess.run(
        cmd,
        capture_output=True,
        check=False,
        timeout=60,
        cwd=directory,
        env={**os.environ, "IDP_ENTITYID": data["idpEntityId"]},
    )
    # The CLI can emit a partial report after catching a validator exception.
    if proc.returncode not in (0, 1) or b"CRITICAL:" in proc.stderr or not report.is_file():
        raise RuntimeError(f"Incomplete {mode} run")
    groups = json.loads(report.read_bytes())["test"]["sp"]
    suffix = "Extra" if mode == "extra" else ""
    metadata = summary(groups["metadata_" + mode]["SpidSpMetadataCheck" + suffix])
    request = summary(groups["authnrequest_" + mode]["SpidSpAuthnReqCheck" + suffix])
    if bool(proc.returncode) != bool(metadata["failed"] + request["failed"]):
        raise RuntimeError(f"Inconsistent {mode} status")
    return {"metadata": metadata, "request": request}


def check_schemas(data, profile):
    # The tool stops at the first successful metadata schema. Check each local
    # schema independently, including Avviso 29 and the SAML protocol schema.
    documents = {
        "saml-schema-metadata-2.0.xsd": data["metadata"],
        "saml-schema-metadata-sp-spid.xsd": data["metadata"],
        "saml-schema-metadata-sp-spid-av29.xsd": data["metadata"],
        "saml-schema-protocol-2.0.xsd": data["request"],
    }
    if profile == PRIVATE:
        root = ET.fromstring(data["metadata"])
        documents["spid-invoicing.xsd"] = root.find(
            ".//{*}ContactPerson[@contactType='billing']/{*}Extensions/{*}CessionarioCommittente"
        )

    rows = []
    for name, document in documents.items():
        schema = xmlschema.XMLSchema(
            str(SCHEMAS / name),
            allow="local",
            locations={"http://www.w3.org/XML/1998/namespace": str(SCHEMAS / "xml.xsd")},
        )
        if document is None:
            result, rule = "failure", "Missing CessionarioCommittente"
        else:
            error = next(schema.iter_errors(document), None)
            result = "success" if error is None else "failure"
            rule = name if error is None else f"{name} at {error.path}"
            rule = re.sub(r"\{[^}]*\}", "", rule)
        rows.append({"test": rule, "method": name, "test_id": [], "result": result})
    result = summary(rows)
    result["details"] = {row["method"]: row["result"] for row in rows}
    return result


def missing_checks(strict, extra, profile, request):
    required = {
        "metadata": {
            "xsd_check",
            "test_xmldsig",
            "test_Signature",
            "test_KeyDescriptor",
            "test_EntityDescriptor",
            "test_SPSSODescriptor",
            "test_NameIDFormat_Transient",
            "test_AssertionConsumerService",
            "test_SingleLogoutService",
            "test_AttributeConsumingService",
            "test_Organization",
            "test_SPSSODescriptor_SPID",
            "test_AssertionConsumerService_SPID",
            "test_AttributeConsumingService_SPID",
            "test_contactperson_email",
            "test_contactperson_phone",
            "test_Contacts_PubPriv",
            "test_Extensions_PubPriv",
            "test_extensions_type",
        },
        "request": {
            "test_xmldsig",
            "test_Signature",
            "test_AuthnRequest",
            "test_AuthnRequest_SPID",
            "test_RelayState",
            "test_Issuer",
            "test_NameIDPolicy",
            "test_RequestedAuthnContext",
        },
    }
    if profile == PRIVATE:
        required["metadata"].update({"test_Contacts_Priv", "test_Contacts_IPACode", "test_Contacts_VATFC"})
    missing = []
    for part, expected in required.items():
        methods = strict[part]["details"]
        missing.extend(f"strict.{part}.{name}" for name in sorted(expected - methods.keys()))
        counts = extra[part]["details"]
        # The extra profile includes the strict checks. Do not count them twice.
        missing.extend(f"extra.{part}.{name}" for name in methods - counts)
    for name in ("test_Signature_extra", "test_SPSSODescriptor_extra", "test_Organization_extra"):
        if not extra["metadata"]["details"][name]:
            missing.append(f"extra.metadata.{name}")
    context = ET.fromstring(request).find("{*}RequestedAuthnContext")
    if context is not None and context.get("Comparison") in ("minimum", "exact"):
        level = context.findtext("{*}AuthnContextClassRef", "")
        if (
            level.endswith(("/SpidL2", "/SpidL3"))
            and not extra["request"]["details"]["test_AuthnRequest_SPID_extra"]
        ):
            missing.append("extra.request.test_AuthnRequest_SPID_extra")
    return missing


def check(data):
    profile = data.get("profile", PUBLIC)
    if profile not in (PUBLIC, PRIVATE):
        raise ValueError("Unsupported SP profile")
    # Use the real RelayState from the submitted form. The tool substitutes "/"
    # when fed raw XML, making its RelayState assertion meaningless.
    payload = base64.b64encode(data["request"].encode()).decode("ascii")
    relay = html.escape(data["relayState"], quote=True)
    action = html.escape(data["idpEntityId"].rstrip("/") + "/samlsso", quote=True)
    form = (
        f'<form method="post" action="{action}"><input name="SAMLRequest" value="{payload}"/>'
        f'<input name="RelayState" value="{relay}"/></form>'
    )
    with tempfile.TemporaryDirectory() as work:
        path = Path(work)
        (path / "sp-metadata.xml").write_text(data["metadata"], encoding="utf-8")
        (path / "authn-request.dump").write_text(form, encoding="utf-8")
        strict = run_checks(path, data, profile, "strict")
        extra = run_checks(path, data, profile, "extra")
    schemas = check_schemas(data, profile)
    missing = missing_checks(strict, extra, profile, data["request"])
    checks = [*strict.values(), *extra.values(), schemas]
    return {
        "profile": profile,
        "validator": f"spid_sp_test {__version__}",
        "strict": strict,
        **extra,
        "schemas": schemas,
        "missing": missing,
        "ok": not missing and all(group["total"] and not group["failed"] for group in checks),
    }


if __name__ == "__main__":
    print(json.dumps(check(json.load(sys.stdin))))
