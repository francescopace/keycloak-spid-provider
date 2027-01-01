"""Check the real Admin CLI against a fresh realm on the disposable RHBK server."""

import json
import os
import subprocess
import sys
from pathlib import Path

from check import require

KCADM = os.environ["KCADM"]
CONFIG = str(Path.home() / "test-kcadm.config")
REALM = "provision"
ALIAS = "intesigroupid"


def cli(*args, **options):
    return subprocess.run(
        [KCADM, *args, "--config", CONFIG], text=True, stdout=subprocess.PIPE, check=True, **options
    ).stdout


def read(resource):
    return json.loads(cli("get", f"identity-provider/instances/{ALIAS}{resource}", "-r", REALM))


def main():
    password = os.environ.pop("SPID_TEST_PASSWORD")
    cli(
        "config",
        "credentials",
        "--server",
        "http://localhost:18082",
        "--realm",
        "master",
        "--user",
        "spid-test",
        env={**os.environ, "KC_CLI_PASSWORD": password},
    )
    cli("create", "realms", "-s", f"realm={REALM}", "-s", "enabled=true")
    command = [
        sys.executable,
        "spid-providers/configure.py",
        "--config",
        CONFIG,
        "--realm",
        REALM,
        "--alias",
        ALIAS,
        "--attribute",
        "dateOfBirth",
        "--apply",
    ]
    subprocess.run(command, check=True)
    provider = read("")
    require(
        provider["enabled"] is False and provider["providerId"] == "saml-spid", "Expected disabled saml-spid"
    )
    mappers = read("/mappers")
    require(len(mappers) == 6, "Expected five standard mappers and one optional mapper")
    names = {m["config"].get("attribute.name") for m in mappers}
    require(names == {None, "name", "familyName", "fiscalNumber", "email", "dateOfBirth"}, "Wrong attributes")
    username = next(
        m["config"] for m in mappers if m["identityProviderMapper"] == "spid-saml-username-idp-mapper"
    )
    # Keycloak may omit the native LOCAL default from the saved representation.
    require(
        username["template"] == "${ATTRIBUTE.fiscalNumber}" and username.get("target", "LOCAL") == "LOCAL",
        "Wrong username",
    )
    duplicate = subprocess.run(command, capture_output=True, check=False)
    require(duplicate.returncode == 1, "Existing alias should stop creation")
    require(read("") == provider, "Existing provider changed")
    require({m["id"] for m in read("/mappers")} == {m["id"] for m in mappers}, "Existing mappers changed")
    print("PASS kcadm provisioning, optional mapper and duplicate alias rejection")


if __name__ == "__main__":
    main()
