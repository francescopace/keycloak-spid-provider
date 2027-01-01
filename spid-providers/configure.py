#!/usr/bin/env python3
"""Preview or create one disabled SPID provider in an existing Keycloak realm."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TEMPLATE = HERE.parent / "docs/template-realm/realm-export.json"
MAPPERS = HERE / "resources/mappers"


def main():
    template = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    providers = {
        p["alias"]: p for p in template["identityProviders"] if p["providerId"] in ("saml-spid", "spid")
    }
    optional = {p.stem: p for p in MAPPERS.glob("*.json")}
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--realm", required=True, help="Existing target realm")
    parser.add_argument("--alias", required=True, choices=sorted(providers))
    parser.add_argument(
        "--attribute",
        action="append",
        default=[],
        choices=sorted(optional),
        help="Additional SPID attribute to request (repeatable)",
    )
    parser.add_argument("--config", help="Configuration file for an authenticated kcadm.sh session")
    parser.add_argument("--apply", action="store_true", help="Create via KCADM (default: print JSON only)")
    args = parser.parse_args()
    if not args.realm.strip():
        parser.error("Provide a nonblank realm name")

    provider = dict(providers[args.alias], enabled=False)
    mappers = [m for m in template["identityProviderMappers"] if m["identityProviderAlias"] == args.alias]
    for name in dict.fromkeys(args.attribute):
        mapper = json.loads(optional[name].read_text(encoding="utf-8"))
        mappers.append(dict(mapper, identityProviderAlias=args.alias))

    if not args.apply:
        plan = {"realm": args.realm, "identityProviders": [provider], "identityProviderMappers": mappers}
        print(json.dumps(plan, indent=2))
        return 0

    def create(resource, payload):
        command = [os.environ.get("KCADM", "kcadm.sh"), "create", resource, "-r", args.realm, "-f", "-"]
        if args.config:
            command.extend(["--config", args.config])
        subprocess.run(command, input=json.dumps(payload), text=True, check=True)

    # Create first so a conflict stops the operation before any mapper is added.
    instances = "identity-provider/instances"
    try:
        create(instances, provider)
        for mapper in mappers:
            create(f"{instances}/{args.alias}/mappers", mapper)
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"Creation stopped: {error}", file=sys.stderr)
        print("Check the realm. Any newly created provider remains disabled.", file=sys.stderr)
        return 1
    print(f"Created disabled SPID provider {args.alias} with {len(mappers)} mappers in {args.realm}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
