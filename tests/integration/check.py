"""Loopback-only browser simulation for the official SPID SAML Check demo."""

import base64
import hashlib
import http.cookiejar
import json
import os
import re
import secrets
import ssl
import sys
import time
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit
from urllib.request import (
    HTTPCookieProcessor,
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from realm import (
    ALIAS,
    CLIENT,
    DEMO,
    ENCRYPTED_ALIAS,
    HTTPS,
    LEGACY_PROVIDER,
    PROVIDER,
    REALM,
    REDIRECT,
)

OIDC = REALM + "/protocol/openid-connect"
IDP_ADMIN = "http://localhost:18082/admin/realms/spid/identity-provider"


def broker_endpoint(alias):
    return REALM + "/broker/" + alias + "/endpoint"


ACS = broker_endpoint(ALIAS)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Page(HTMLParser):
    def __init__(self, url, body):
        super().__init__()
        self.url = url
        self.links = {}
        self.forms = []
        self.current = None
        self.body = body
        if body.lstrip().startswith(b"<"):
            self.feed(body.decode())

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "a" and "href" in values:
            self.links[values.get("id")] = urljoin(self.url, values["href"])
        elif tag == "form":
            self.current = {}
            self.forms.append((urljoin(self.url, values.get("action", "")), self.current))
        elif tag == "input" and self.current is not None and values.get("name"):
            self.current[values["name"]] = values.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None

    def handle_data(self, data):
        # RHBK 24's SPID-only theme sets the broker links in JavaScript.
        providers = re.search(r"window\.spidproviders\s*=\s*\{([^}]*)\}", data)
        if providers:
            for alias, url in re.findall(r'"([^"]+)"\s*:\s*"([^"]+)"', providers[1]):
                self.links["social-" + alias] = urljoin(self.url, url)

    def form(self, action):
        for url, inputs in self.forms:
            if url == action:
                return inputs
        raise AssertionError(
            f"Expected form {action}, got {[(urlsplit(url).path, list(data)) for url, data in self.forms]}"
        )


class Browser:
    def __init__(self):
        # The local IdP uses a disposable, self-signed HTTPS certificate.
        # Browsers treat HTTP localhost as a secure context. visit() only permits the loopback origins below.
        policy = http.cookiejar.DefaultCookiePolicy(secure_protocols=("http", "https"))
        self.history = []
        self.http = build_opener(
            NoRedirect(),
            ProxyHandler({}),
            HTTPCookieProcessor(http.cookiejar.CookieJar(policy)),
            HTTPSHandler(context=ssl.create_default_context(cafile=sys.argv[1])),
        )

    def visit(self, url, data=None, headers=None, expected_status=(200,), *, method=None):
        for _ in range(12):
            self.history.append(urlsplit(url).path)
            if url.partition("?")[0] in (REDIRECT, HTTPS + "/callback"):
                return Page(url, b"")
            parts = urlsplit(url)
            require(
                (parts.scheme, parts.netloc)
                in [
                    ("http", "localhost:18082"),
                    ("https", "localhost:18443"),
                    ("https", "localhost:18444"),
                ],
                "Unexpected origin",
            )
            body = urlencode(data).encode() if isinstance(data, dict) else data
            request = Request(url, body, headers or {}, method=method)
            try:
                with self.http.open(request, timeout=30) as result:
                    require(
                        result.status in expected_status,
                        f"Unexpected HTTP {result.status}",
                    )
                    return Page(url, result.read())
            except HTTPError as exc:
                if exc.code in expected_status:
                    return Page(url, exc.read())
                if exc.code not in (301, 302, 303):
                    raise AssertionError(f"{parts.path} returned HTTP {exc.code}") from None
                url = urljoin(url, exc.headers["Location"])
                headers = data = method = None
        raise AssertionError("Too many redirects")


def admin_headers(browser):
    token = json.loads(
        browser.visit(
            "http://localhost:18082/realms/master/protocol/openid-connect/token",
            {
                "client_id": "admin-cli",
                "grant_type": "password",
                "username": "admin",
                "password": os.environ["SPID_TEST_PASSWORD"],
            },
        ).body
    )
    return {"Authorization": "Bearer " + token["access_token"]}


def import_config(browser, headers, metadata_url=DEMO + "/metadata.xml", *, provider_id=PROVIDER):
    boundary = secrets.token_hex()
    metadata = browser.visit(metadata_url).body
    upload = (
        (
            f'--{boundary}\r\nContent-Disposition: form-data; name="providerId"\r\n\r\n{provider_id}\r\n'
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="demo.xml"\r\n'
            "Content-Type: application/xml\r\n\r\n"
        ).encode()
        + metadata
        + f"\r\n--{boundary}--\r\n".encode()
    )
    return json.loads(
        browser.visit(
            IDP_ADMIN + "/import-config",
            upload,
            {**headers, "Content-Type": "multipart/form-data; boundary=" + boundary},
        ).body
    )


def check_instance(browser, headers, instance, provider_id):
    provider = json.loads(browser.visit(instance, headers=headers).body)
    require(provider["providerId"] == provider_id, f"Unexpected provider ID at {instance}")
    types = json.loads(browser.visit(instance + "/mapper-types", headers=headers).body)
    require(
        {"spid-saml-username-idp-mapper", "spid-user-attribute-idp-mapper"} <= types.keys(),
        f"Missing SPID mapper types for {provider_id}",
    )
    return provider


def check_admin_api(browser, headers, provider_id):
    provider = json.loads(browser.visit(IDP_ADMIN + "/providers/" + provider_id, headers=headers).body)
    fields = {p["name"] for p in provider["configProperties"]}
    require({"organizationNames", "billingIdPaese"} <= fields, "Missing SPID properties in the admin API")
    saml_fields = {"signingCertificate", "singleSignOnServiceUrl", "singleLogoutServiceUrl"}
    if provider_id == LEGACY_PROVIDER:
        require(saml_fields <= fields, "Missing legacy SAML fields")
    else:
        require(fields.isdisjoint(saml_fields), "Unexpected native SAML fields")
    imported = import_config(browser, headers, provider_id=provider_id)
    require(
        imported["idpEntityId"] == DEMO and imported["singleSignOnServiceUrl"] == DEMO + "/samlsso",
        "Unexpected metadata import",
    )
    require(
        imported.get("signingCertificate")
        and all(imported[key] == "true" for key in ("validateSignature", "wantAuthnRequestsSigned")),
        "Invalid trust configuration",
    )
    print(f"OK  admin API configuration and IdP metadata import for {provider_id}")


def check_aggregate_endpoints(metadata, realm):
    # Both factories share a single sequence of indexes in alias order.
    expected = [realm + "/broker/" + alias + "/endpoint" for alias in (ALIAS, ENCRYPTED_ALIAS)]
    services = metadata.findall(".//{*}AssertionConsumerService")
    require([s.get("Location") for s in services] == expected, "Unexpected ACS order")
    require([s.get("index") for s in services] == ["0", "1"], "Unexpected ACS indexes")
    require(
        [s.get("Location") for s in metadata.findall(".//{*}SingleLogoutService")] == expected,
        "Unexpected logout endpoints",
    )


def authorize(browser, realm, redirect):
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe()
    auth = browser.visit(
        realm
        + "/protocol/openid-connect/auth?"
        + urlencode(
            {
                "client_id": CLIENT,
                "response_type": "code",
                "scope": "openid profile email",
                "redirect_uri": redirect,
                "state": state,
                "code_challenge_method": "S256",
                "code_challenge": challenge,
            }
        )
    )
    return auth, state, verifier


def exchange_code(browser, realm, redirect, callback, state, verifier):
    params = parse_qs(urlsplit(callback.url).query)
    require(
        callback.url.partition("?")[0] == redirect and params.get("state") == [state] and "code" in params,
        "Expected OIDC code and state at the registered callback",
    )
    tokens = json.loads(
        browser.visit(
            realm + "/protocol/openid-connect/token",
            {
                "client_id": CLIENT,
                "code": params["code"][0],
                "grant_type": "authorization_code",
                "redirect_uri": redirect,
                "code_verifier": verifier,
            },
        ).body
    )
    require(tokens.get("access_token") and tokens.get("id_token"), "OIDC exchange failed")
    return tokens


def check_session(browser, realm, redirect, *, active):
    state = secrets.token_urlsafe()
    silent = browser.visit(
        realm
        + "/protocol/openid-connect/auth?"
        + urlencode(
            {
                "client_id": CLIENT,
                "response_type": "code",
                "scope": "openid",
                "redirect_uri": redirect,
                "prompt": "none",
                "state": state,
                "code_challenge_method": "S256",
                "code_challenge": secrets.token_urlsafe(32),
            }
        )
    )
    params = parse_qs(urlsplit(silent.url).query)
    require(
        silent.url.partition("?")[0] == redirect and params.get("state") == [state],
        "Silent login returned the wrong callback or state",
    )
    if active:
        require("code" in params and "error" not in params, "Missing SSO session before logout")
    else:
        require(
            params.get("error") == ["login_required"] and "code" not in params, "SSO session still active"
        )


def demo_response(browser, page, *, alias=ALIAS, username="ada", password="password123"):
    link = page.links["social-" + alias]
    require(link.startswith(REALM + "/broker/" + alias + "/login"), "Missing SPID login link")
    request = browser.visit(link).form(DEMO + "/samlsso")
    xml = ET.fromstring(base64.b64decode(request["SAMLRequest"]))
    require(xml.find("{*}Signature") is not None, "Unsigned AuthnRequest")
    require(xml.find("{*}Issuer").get("NameQualifier") == REALM, "Missing NameQualifier")
    require(xml.find("{*}NameIDPolicy").get("SPNameQualifier") == REALM, "Missing SPNameQualifier")
    require(xml.find("{*}NameIDPolicy").get("AllowCreate") is None, "Unexpected AllowCreate")
    print("OK  SPID theme, signed AuthnRequest and SPID qualifiers")
    start = browser.visit(DEMO + "/samlsso", request)
    form = browser.visit(DEMO + "/start", start.form(DEMO + "/start"))
    credentials = form.form(DEMO + "/login")
    credentials.update(username=username, password=password)
    # The demo issues timestamps with one-second resolution.
    time.sleep(1.1)
    confirm = browser.visit(DEMO + "/login", credentials)
    response = confirm.form(broker_endpoint(alias))
    saml = ET.fromstring(base64.b64decode(response["SAMLResponse"]))
    require(saml.find(".//{*}AuthnContextClassRef").text == "https://www.spid.gov.it/SpidL2", "Expected L2")
    require(saml.get("InResponseTo") == xml.get("ID"), "Uncorrelated response")
    require(
        saml.find("{*}Signature") is not None and saml.find("{*}Assertion/{*}Signature") is not None,
        "Missing response or assertion signature",
    )
    print("OK  SPID SAML Check L2 login and signed response with signed assertion")
    return response


def login(browser, invalid_signature=False):
    auth, state, verifier = authorize(browser, REALM, REDIRECT)
    response = demo_response(browser, auth)
    if invalid_signature:
        saml = ET.fromstring(base64.b64decode(response["SAMLResponse"]))
        # Change a byte of the demo response signature, leaving the assertion untouched.
        original = base64.b64decode(response["SAMLResponse"])
        signature = saml.find("{*}Signature/{*}SignatureValue").text.encode()
        changed = (b"B" if signature.startswith(b"A") else b"A") + signature[1:]
        require(signature in original, "Signature value not found")
        response["SAMLResponse"] = base64.b64encode(original.replace(signature, changed, 1)).decode()
        result = browser.visit(ACS, response, expected_status=(200, 400))
        require(result.url == ACS, "Invalid response must not be redirected to the application")
        require(b"kc-error-message" in result.body or b"pf-m-danger" in result.body, "Missing error page")
        check_session(browser, REALM, REDIRECT, active=False)
        print("OK  Keycloak rejected the invalid signature without opening a session")
        return
    callback = browser.visit(ACS, response)
    tokens = exchange_code(browser, REALM, REDIRECT, callback, state, verifier)
    profile = json.loads(
        browser.visit(OIDC + "/userinfo", headers={"Authorization": "Bearer " + tokens["access_token"]}).body
    )
    require(profile["preferred_username"].upper() == "LVLDAA85T50G702B", "Unexpected fiscalNumber mapping")
    print("OK  OIDC code, PKCE, token exchange and username without TINIT-")
    return tokens, profile["sub"]


def logout(browser, tokens):
    check_session(browser, REALM, REDIRECT, active=True)
    browser.history.clear()
    state = secrets.token_urlsafe()
    page = browser.visit(
        OIDC
        + "/logout?"
        + urlencode(
            {"id_token_hint": tokens["id_token"], "post_logout_redirect_uri": REDIRECT, "state": state}
        )
    )
    request = page.form(DEMO + "/samlsso")
    xml = ET.fromstring(base64.b64decode(request["SAMLRequest"]))
    require(xml.tag.endswith("}LogoutRequest") and xml.find("{*}Signature") is not None, "Unsigned logout")
    require(xml.find("{*}Issuer").get("NameQualifier") == REALM, "Wrong logout issuer qualifier")
    start = browser.visit(DEMO + "/samlsso", request).form(DEMO + "/start")
    callback = browser.visit(DEMO + "/start", start)
    require(
        urlsplit(ACS).path in browser.history
        and callback.url.partition("?")[0] == REDIRECT
        and parse_qs(urlsplit(callback.url).query).get("state") == [state],
        "Incomplete logout at " + urlsplit(callback.url).path,
    )
    check_session(browser, REALM, REDIRECT, active=False)
    print("OK  signed SPID POST logout, broker callback, return to OIDC client and closed SSO session")


if __name__ == "__main__":
    admin = Browser()
    headers = admin_headers(admin)
    for provider_id in (LEGACY_PROVIDER, PROVIDER):
        check_admin_api(admin, headers, provider_id)
    for alias in (ALIAS, ENCRYPTED_ALIAS):
        check_instance(admin, headers, IDP_ADMIN + "/instances/" + alias, LEGACY_PROVIDER)
    browser = Browser()
    for path, index in [(REALM + "/spid-sp-metadata", "0"), (ACS + "/descriptor", "1")]:
        metadata = ET.fromstring(browser.visit(path).body)
        require(metadata.find("{*}Signature") is not None, "Missing metadata signature")
        if index == "0":
            check_aggregate_endpoints(metadata, REALM)
        logout_services = metadata.findall(".//{*}SingleLogoutService")
        require(
            any(
                s.get("Location") == ACS and s.get("Binding", "").endswith(":HTTP-POST")
                for s in logout_services
            ),
            "Missing POST logout service",
        )
        require(metadata.find(".//{*}AssertionConsumerService").get("index") == index, "Incorrect ACS index")
    print("OK  signed SP metadata on both endpoints")
    login(Browser(), invalid_signature=True)
    tokens, subject = login(browser)
    logout(browser, tokens)
    tokens, returning_subject = login(browser)
    require(subject == returning_subject, "Returning user mapped to a different Keycloak account")
    print("OK  returning SPID user retained the same OIDC subject")
    logout(browser, tokens)
