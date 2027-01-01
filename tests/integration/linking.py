"""Verify first broker login against local and SPID-only accounts in the demo realm."""

import json
import secrets
from urllib.parse import urlsplit

from check import (
    ACS,
    ALIAS,
    OIDC,
    REALM,
    REDIRECT,
    Browser,
    admin_headers,
    authorize,
    broker_endpoint,
    demo_response,
    exchange_code,
    login,
    require,
)
from realm import ENCRYPTED_ALIAS as SECOND_ALIAS

USERS = "http://localhost:18082/admin/realms/spid/users"
DEMO_USER = "cristoforocolombo"
USERNAME = "clmcst42r12d969z"  # Normalized fiscalNumber of the AgID demo user.


def create_local_user(admin, headers, password):
    user = {
        "username": USERNAME,
        "firstName": "Cristoforo",
        "lastName": "Test",
        "enabled": True,
        "credentials": [{"type": "password", "value": password, "temporary": False}],
    }
    admin.visit(
        USERS,
        json.dumps(user).encode(),
        {**headers, "Content-Type": "application/json"},
        expected_status=(201,),
    )
    users = json.loads(admin.visit(USERS + "?exact=true&username=" + USERNAME, headers=headers).body)
    require(len(users) == 1, "Expected a unique pre-existing local user")
    return users[0]["id"]


def linking_form(page):
    forms = [
        (url, fields)
        for url, fields in page.forms
        if url.partition("?")[0] == REALM + "/login-actions/first-broker-login"
    ]
    require(len(forms) == 1, "Expected a single first broker login form at " + urlsplit(page.url).path)
    return forms[0]


def confirm_link(browser, alias, username):
    initial, state, verifier = authorize(browser, REALM, REDIRECT)
    require(all("password" not in fields for _, fields in initial.forms), "Password on initial login page")
    response = demo_response(browser, initial, alias=alias, username=username)
    confirm = browser.visit(broker_endpoint(alias), response)
    action, _ = linking_form(confirm)
    require(b'id="linkAccount"' in confirm.body, "Missing explicit link confirmation")
    challenge = browser.visit(action, {"submitAction": "linkAccount"})
    require("social-" + alias not in challenge.links, "Cannot verify ownership with the new IdP")
    return challenge, state, verifier


def linked_aliases(admin, headers, user_id):
    links = json.loads(admin.visit(USERS + "/" + user_id + "/federated-identity", headers=headers).body)
    return {link["identityProvider"] for link in links}


def check_subject(browser, callback, state, verifier, user_id):
    tokens = exchange_code(browser, REALM, REDIRECT, callback, state, verifier)
    headers = {"Authorization": "Bearer " + tokens["access_token"]}
    profile = json.loads(browser.visit(OIDC + "/userinfo", headers=headers).body)
    require(profile["sub"] == user_id, "Expected the pre-existing local account")


def check_password_link():
    admin = Browser()
    headers = admin_headers(admin)
    password = secrets.token_urlsafe(32)
    user_id = create_local_user(admin, headers, password)

    browser = Browser()
    challenge, state, verifier = confirm_link(browser, ALIAS, DEMO_USER)
    action, fields = linking_form(challenge)
    require(fields.get("username") == USERNAME and "password" in fields, "Missing local password challenge")
    require(not linked_aliases(admin, headers, user_id), "Account linked without proof of ownership")
    retry = browser.visit(action, {**fields, "password": "wrong"}, expected_status=(200, 401))
    action, fields = linking_form(retry)
    require(
        "password" in fields and not linked_aliases(admin, headers, user_id),
        "Invalid password linked the account",
    )
    print("OK  SPID-only initial login, explicit linking and rejection of an invalid local password")

    callback = browser.visit(action, {**fields, "password": password})
    check_subject(browser, callback, state, verifier, user_id)
    require(linked_aliases(admin, headers, user_id) == {ALIAS}, "Missing SPID account link")
    returning = Browser()
    initial, state, verifier = authorize(returning, REALM, REDIRECT)
    response = demo_response(returning, initial, username=DEMO_USER)
    check_subject(returning, returning.visit(ACS, response), state, verifier, user_id)
    print("OK  verified SPID link and repeat login retained the pre-existing local user ID")


def check_second_provider():
    # Ada's first SPID login creates an account without a local password.
    _, user_id = login(Browser())
    admin = Browser()
    headers = admin_headers(admin)
    credentials = json.loads(admin.visit(USERS + "/" + user_id + "/credentials", headers=headers).body)
    require(not credentials, "Expected an account without local credentials")
    browser = Browser()
    challenge, state, verifier = confirm_link(browser, SECOND_ALIAS, "ada")
    require(linked_aliases(admin, headers, user_id) == {ALIAS}, "Unexpected link before verification")
    require("social-" + ALIAS in challenge.links, "Missing the original SPID provider for reauthentication")
    response = demo_response(browser, challenge)
    check_subject(browser, browser.visit(ACS, response), state, verifier, user_id)
    require(linked_aliases(admin, headers, user_id) == {ALIAS, SECOND_ALIAS}, "Missing second SPID link")
    print("OK  passwordless SPID user verified the second link with the first IdP and retained the same ID")


if __name__ == "__main__":
    check_password_link()
    check_second_provider()
