"""Verify the offline provider ID migration against the demo realm populated by linking.py."""

import json
import sys
from pathlib import Path

from check import (
    IDP_ADMIN,
    Browser,
    admin_headers,
    authorize,
    broker_endpoint,
    demo_response,
    login,
    require,
)
from linking import DEMO_USER, USERS, check_subject
from realm import ALIAS, ENCRYPTED_ALIAS, LEGACY_PROVIDER, PROVIDER, REALM, REDIRECT


def accounts(get):
    users = {}
    for user in get(USERS):
        links = get(USERS + "/" + user["id"] + "/federated-identity")
        users[user["id"]] = {
            "username": user["username"],
            "links": sorted(links, key=lambda link: link["identityProvider"]),
        }
    return users


def snapshot(get, provider_id):
    providers = {}
    mappers = []
    for provider in get(IDP_ADMIN + "/instances"):
        alias = provider["alias"]
        require(provider["providerId"] == provider_id, "Unexpected SPID provider type")
        providers[alias] = [provider.get("internalId"), provider["enabled"]]
        mappers.extend(get(IDP_ADMIN + "/instances/" + alias + "/mappers"))
    mappers.sort(key=lambda mapper: (mapper["identityProviderAlias"], mapper["name"]))
    require(mappers and all(m.get("id") for m in mappers), "Expected SPID mappers with IDs")
    return {"providers": providers, "mappers": mappers, "users": accounts(get)}


def check_returning_user(alias, username, user_id):
    browser = Browser()
    initial, state, verifier = authorize(browser, REALM, REDIRECT)
    response = demo_response(browser, initial, alias=alias, username=username)
    check_subject(browser, browser.visit(broker_endpoint(alias), response), state, verifier, user_id)


if __name__ == "__main__":
    phase, filename = sys.argv[2:]
    path = Path(filename)
    admin = Browser()
    headers = admin_headers(admin)

    def get(url):
        return json.loads(admin.visit(url, headers=headers).body)

    if phase == "before":
        _, subject = login(Browser())
        state = snapshot(get, LEGACY_PROVIDER)
        users = state["users"]
        require(len(users) == 2, "Expected the local and SPID-only accounts")
        links = users[subject]["links"]
        require(
            {link["identityProvider"] for link in links} == {ALIAS, ENCRYPTED_ALIAS}, "Missing SPID links"
        )
        require(sum(len(u["links"]) for u in users.values()) == 3, "Missing local account link")
        path.write_text(json.dumps({**state, "subject": subject}))
    else:
        require(phase == "after", "Expected before or after")
        source = json.loads(path.read_text())
        # Inspect the imported links before a new login could recreate one.
        target = snapshot(get, PROVIDER)
        for field in ("providers", "mappers", "users"):
            require(target[field] == source[field], f"Import changed {field}")
        _, subject = login(Browser())
        require(subject == source["subject"], "Returning SPID user changed OIDC subject")
        check_returning_user(ENCRYPTED_ALIAS, "ada", subject)
        (local_id,) = set(source["users"]) - {subject}
        check_returning_user(ALIAS, DEMO_USER, local_id)
        require(accounts(get) == source["users"], "Login changed accounts or links")
        print(
            f"OK  offline migration retained {len(target['providers'])} aliases, "
            f"{len(target['mappers'])} mappers with their IDs, "
            "2 users, 3 federated links and both OIDC subjects"
        )
