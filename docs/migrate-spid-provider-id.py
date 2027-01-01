"""Convert SPID provider IDs in a single offline RHBK directory export."""

import argparse
import json
import tempfile
from pathlib import Path


class InvalidExport(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise InvalidExport(message)


def unique_fields(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate JSON field.")
    require("**********" not in result.values(), "Masked data. Use a full CLI export.")
    return result


def invalid_number(_):
    raise InvalidExport("Invalid JSON number.")


def read_export(path):
    raw = path.read_bytes()
    data = json.loads(raw, object_pairs_hook=unique_fields, parse_constant=invalid_number)
    require(isinstance(data, dict), "Expected a JSON object.")
    return data, raw


def records(data, key):
    items = data.get(key)
    require(isinstance(items, list) and all(isinstance(item, dict) for item in items), f"Invalid {key}.")
    return items


def convert(source, destination, expected_users):
    files = list(source.iterdir())
    require(all(p.is_file() and not p.is_symlink() for p in files), "Expected regular files only.")
    realms = [p for p in files if p.name.endswith("-realm.json")]
    require(len(realms) == 1, "Export one realm per directory.")
    realm_file = realms[0]
    realm, _ = read_export(realm_file)
    name = realm_file.name.removesuffix("-realm.json")
    require(
        name and realm.get("realm") == name and realm.get("id") and realm.get("keycloakVersion"),
        "Expected a named CLI realm export.",
    )
    require(
        not realm.get("users") and not realm.get("federatedUsers"), "Export with --users different_files."
    )

    # User links and mappers reference an alias, which can itself be named 'spid'.
    aliases = set()
    changed = 0
    for provider in records(realm, "identityProviders"):
        alias = provider.get("alias")
        require(isinstance(alias, str) and alias and alias not in aliases, "Missing or duplicate IdP alias.")
        aliases.add(alias)
        if provider.get("providerId") == "spid":
            provider["providerId"] = "saml-spid"
            changed += 1
    mappers = records(realm, "identityProviderMappers") if "identityProviderMappers" in realm else []
    for mapper in mappers:
        require(mapper.get("identityProviderAlias") in aliases, "Mapper has an unknown IdP alias.")

    remaining = set(files) - {realm_file}
    user_ids = set()
    links = 0
    for suffix, key in (("users", "users"), ("federated-users", "federatedUsers")):
        index = 0
        while (part := source / f"{name}-{suffix}-{index}.json") in remaining:
            remaining.remove(part)
            data, raw = read_export(part)
            require(data.get("realm") == name, "User file belongs to another realm.")
            for user in records(data, key):
                uid = user.get("id")
                require(isinstance(uid, str) and uid and uid not in user_ids, "Missing or duplicate user ID.")
                user_ids.add(uid)
                if "federatedIdentities" in user:
                    for link in records(user, "federatedIdentities"):
                        require(link.get("identityProvider") in aliases, "Unknown federated identity alias.")
                        require(link.get("userId"), "Missing federated identity ID.")
                        links += 1
            if destination:
                (destination / part.name).write_bytes(raw)
            index += 1
    require(not remaining, "Unexpected file or gap in numbered user files.")
    users = len(user_ids)
    require(users, "No user records found. Use a full CLI export with --users different_files.")
    require(expected_users is None or expected_users == users, "User count differs from --expected-users.")
    if destination:
        (destination / realm_file.name).write_text(
            json.dumps(realm, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8"
        )
    return (
        f"{changed} provider IDs, {users} user records, {links} federated links, {len(mappers)} IdP mappers"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="kc.sh export --dir directory with --users different_files")
    parser.add_argument("--output", type=Path, help="new directory outside the source (default: dry run)")
    parser.add_argument("--expected-users", type=int, help="total user records, required with --output")
    args = parser.parse_args()
    try:
        if not args.output:
            print("Dry run:", convert(args.source, None, args.expected_users))
            return
        require(args.expected_users is not None, "Supply --expected-users from the source inventory.")
        target = args.output
        require(
            not target.resolve().is_relative_to(args.source.resolve()), "Output must be outside the source."
        )
        require(not target.exists() and not target.is_symlink(), "Output already exists.")
        # Publish only a complete copy. The temporary directory and the output are private.
        with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
            stage = Path(tmp) / "export"
            stage.mkdir(mode=0o700)
            summary = convert(args.source, stage, args.expected_users)
            for path in stage.iterdir():
                path.chmod(0o600)
            stage.rename(target)
        print("Converted:", summary)
    except InvalidExport as error:
        parser.error(str(error))
    except (OSError, ValueError, TypeError, RecursionError):
        parser.error("Cannot read, parse or write the export. Check JSON, paths and permissions.")


if __name__ == "__main__":
    main()
