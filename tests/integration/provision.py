"""Run the RHBK 24 installer against an isolated realm with a duplicate second alias."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

from check import require

KCADM = os.environ["KCADM"]
SERVER = "http://localhost:18082"
REALM = "provision"
INSTANCES = "identity-provider/instances"
RESOURCES = Path("spid-providers/resources")


def configure(password, duplicate):
    # The RHBK 24 CLI reads the password from stdin. Wait for the installer
    # to regain control of stdin before confirming its interactive prompt.
    command = ["bash", "spid-providers/configure.sh", KCADM, SERVER, REALM]
    with subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    ) as proc:
        proc.stdin.write(password + "\n")
        proc.stdin.flush()
        for line in proc.stdout:
            if "Creating SPID providers on" in line:
                break
        else:
            raise AssertionError("Installer failed to authenticate")
        output, _ = proc.communicate("y\n", timeout=180)
        require(proc.returncode != 0, "Installer accepted duplicate provider")
        require(f"Creating Identity Provider with alias {duplicate}" in output, "Stopped before duplicate")
        require(f"Creating custom mappers for provider {duplicate}" not in output, "Overwrote provider")


def main():
    password = os.environ.pop("SPID_TEST_PASSWORD")
    # Each kcadm invocation starts a short-lived JVM.
    os.environ["KC_OPTS"] = "-XX:TieredStopAtLevel=1"
    with tempfile.TemporaryDirectory() as work:
        os.environ["TMPDIR"] = work

        def cli(*args, stdin=subprocess.DEVNULL):
            return subprocess.run(
                [KCADM, *args, "--config", work + "/session"],
                check=True,
                text=True,
                stdin=stdin,
                stdout=subprocess.PIPE,
                timeout=60,
            ).stdout

        def read(resource):
            return json.loads(cli("get", INSTANCES + resource, "-r", REALM))

        # RHBK 24 reads the password asynchronously. Keep the writer open
        # until kcadm exits so EOF cannot interrupt the login on Linux.
        reader, writer = os.pipe()
        with os.fdopen(reader) as source, os.fdopen(writer, "w") as sink:
            print(password, file=sink, flush=True)
            cli("config", "credentials", "--server", SERVER, "--realm", "master", "--user", "admin", stdin=source)
        cli("create", "realms", "-s", f"realm={REALM}", "-s", "enabled=true")
        cli(
            "create",
            "authentication/flows/first%20broker%20login/copy",
            "-r",
            REALM,
            "-s",
            "newName=First broker login SPID",
        )
        # A duplicate in second position exercises a complete provider with
        # every mapper without launching another 200 JVMs for the other aliases.
        cli("create", INSTANCES, "-r", REALM, "-f", RESOURCES / "idp/namirialid.json")
        existing = read("/namirialid")
        configure(password, "namirialid")
        require(read("/namirialid") == existing and not read("/namirialid/mappers"), "Duplicate was changed")
        provider = read("/infocertid")
        require(provider["providerId"] == "saml-spid", "Wrong provider type")
        mappers = {m["name"]: m for m in read("/infocertid/mappers")}
        require(len(mappers) == 15, "Expected all 15 SPID mappers")
        for path in (RESOURCES / "mappers").glob("*.json"):
            expected = json.loads(path.read_text().replace("CHANGE-IT", "infocertid"))
            saved = mappers[expected["name"]]
            require(all(saved[key] == value for key, value in expected.items()), f"Incorrect {path.name}")
        configure(password, "infocertid")
        require(read("/infocertid") == provider, "Existing provider changed")
        require({m["name"]: m for m in read("/infocertid/mappers")} == mappers, "Existing mappers changed")
        print("PASS kcadm provisioning, 15 SPID mappers and duplicate alias rejection")


if __name__ == "__main__":
    main()
