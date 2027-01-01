"""Run the SP cases from the pinned AgID validator against disposable Keycloak realms."""

import base64
import hashlib
import json
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from check import Browser, authorize, check_session, exchange_code, require
from realm import ALIAS, HTTPS, PRIVATE, PUBLIC, VALIDATOR

REDIRECT = HTTPS + "/callback"
LEVELS = "https://www.spid.gov.it/SpidL"
ERROR_CODES = {
    "104": "Exceeded the maximum number of login attempts",
    "105": "User has no matching credentials",
    "106": "Timeout during user authentication",
    "107": "User declined consent",
    "108": "Identity suspended",
    "111": "Authentication canceled by user",
}
MOCK = Path(__file__).parent / "mock" / "mock.sh"
RUN_ERRORS = (
    AssertionError,
    ValueError,
    KeyError,
    OSError,
    HTTPException,
    ET.ParseError,
    subprocess.SubprocessError,
)


def expected(test):
    # The catalog leaves three requested-level cases and three policy cases open.
    case = test["id"]
    if case in {"94", "95", "96"}:
        return "accept" if case == "95" else "reject"
    if case in {"103", "112", "113"}:
        # This SP requires fiscalNumber and a signed, valid assertion.
        return "reject"
    match = re.search(r"Risultato atteso:\s*(OK|KO)\b", test["description"], re.IGNORECASE)
    require(match, f"No expectation for {case}")
    return "accept" if match.group(1).upper() == "OK" else "reject"


def begin(browser, realm, *, alias=ALIAS, comparison="exact"):
    auth, state, verifier = authorize(browser, realm, REDIRECT)
    request = browser.visit(auth.links["social-" + alias]).form(VALIDATOR + "/samlsso")
    xml = ET.fromstring(base64.b64decode(request["SAMLRequest"]))
    level = LEVELS + ("1" if realm == PRIVATE else "2")
    context = xml.find("{*}RequestedAuthnContext")
    require(context is not None and context.get("Comparison") == comparison, f"Expected {comparison}")
    levels = [ref.text for ref in context.findall("{*}AuthnContextClassRef")]
    require(levels == [level], f"Expected a single SPID level {level}")
    return request, state, verifier


def descriptors(realm, profile, *, alias=ALIAS, comparison="exact"):
    browser = Browser()
    request, _, _ = begin(browser, realm, alias=alias, comparison=comparison)
    exchange = {
        "profile": profile,
        "metadata": browser.visit(realm + "/spid-sp-metadata").body.decode(),
        "request": base64.b64decode(request["SAMLRequest"]).decode(),
        "relayState": request["RelayState"],
        "idpEntityId": VALIDATOR,
    }
    run = subprocess.run(
        [MOCK, "descriptors"],
        input=json.dumps(exchange),
        text=True,
        stdout=subprocess.PIPE,
        timeout=160,
        check=True,
    )
    return json.loads(run.stdout)


def generate(browser, realm, request, case, *, sign=None):
    # Same login, metadata workspace and response generator used by the validator UI.
    query = urlencode({"user": "validator", "password": hashlib.sha256(b"validator").hexdigest()})
    login = json.loads(browser.visit(VALIDATOR + "/login?" + query).body)
    api_key = "?" + urlencode({"apikey": login["apikey"]})
    browser.visit(VALIDATOR + "/samlsso", request)
    store = json.loads(browser.visit(VALIDATOR + "/api/store" + api_key).body)
    require(store and store.get("metadata_SP_XML"), "Missing validator workspace")
    require(ET.fromstring(store["metadata_SP_XML"]).get("entityID") == realm, "Wrong validator SP")
    # Default validator timestamps have a one-second resolution.
    time.sleep(1.05)
    # None selects the original catalog settings. The additional encrypted
    # migration fixture signs inside the mock after adding its custom attribute.
    payload = json.dumps({"params": [], "sign_response": sign, "sign_assertion": sign}).encode()
    result = browser.visit(
        VALIDATOR + "/api/test-response/test-suite-1/" + case + api_key,
        payload,
        {"Content-Type": "application/json"},
    )
    answer = json.loads(result.body)
    require(answer["relayState"] == request["RelayState"], "Validator lost RelayState")
    if case in {"1", "1-NS"}:
        # At L2/L3 the validator silently switches case 1 to 1-NS.
        statement = ET.fromstring(answer["compiled"]).find(".//{*}AuthnStatement")
        require(statement is not None, "Missing AuthnStatement")
        require(bool(statement.get("SessionIndex")) == (case == "1"), "Wrong session template")
    return {
        "SAMLResponse": base64.b64encode(answer["compiled"].encode()).decode(),
        "RelayState": answer["relayState"],
    }


def logout(browser, realm, token, state):
    check_session(browser, realm, REDIRECT, active=True)
    browser.history.clear()
    callback = browser.visit(
        realm
        + "/protocol/openid-connect/logout?"
        + urlencode(
            {"id_token_hint": token["id_token"], "post_logout_redirect_uri": REDIRECT, "state": state}
        )
    )
    require(
        "/samlsso" in browser.history
        and "/start" in browser.history
        and urlsplit(realm).path + "/broker/" + ALIAS + "/endpoint" in browser.history,
        "Validator logout response not processed",
    )
    require(
        callback.url.partition("?")[0] == REDIRECT
        and parse_qs(urlsplit(callback.url).query).get("state") == [state],
        "Missing logout redirect",
    )
    check_session(browser, realm, REDIRECT, active=False)


def run_case(case, logout_result):
    realm = PRIVATE if case == "1" else PUBLIC
    browser = Browser()
    request, state, verifier = begin(browser, realm)
    response = generate(browser, realm, request, case)
    acs = realm + "/broker/" + ALIAS + "/endpoint"
    page = browser.visit(acs, response, expected_status=(200, 400))
    params = parse_qs(urlsplit(page.url).query)
    if "code" in params:
        token = exchange_code(browser, realm, REDIRECT, page, state, verifier)
        if case == "1":
            try:
                logout(browser, realm, token, state)
                logout_result.update(passed=True)
            except RUN_ERRORS as error:
                logout_result.update(reason=reason(error))
        return "accept"
    # A transport error, blank page or interactive first-login form is not a rejection.
    require(
        page.url.startswith(realm + "/") and "/first-broker-login" not in page.url,
        "Unexpected error location",
    )
    require(b"kc-error-message" in page.body or b"pf-m-danger" in page.body, "Missing error page")
    if case == "61":
        # A missing InResponseTo on SubjectConfirmationData triggers the provider's correlation check.
        require(
            b"InResponseTo of SubjectConfirmationData" in page.body and b"SpidSamlCheck_" not in page.body,
            "Expected the English SPID correlation error",
        )
    if case in {"94", "96", "97"}:
        require(b"AuthContextClassRef" in page.body, "Expected SPID level rejection")
    if case in ERROR_CODES:
        require(ERROR_CODES[case].encode() in page.body, "Wrong SPID error code")
    check_session(browser, realm, REDIRECT, active=False)
    return "reject"


def reason(error):
    # Avoid logging XML, API keys, tokens and redirect query strings.
    return str(error) if isinstance(error, AssertionError) else type(error).__name__


def execute(test, logout_result=None):
    result = {"id": test["id"], "expected": expected(test)}
    try:
        result["actual"] = run_case(test["id"], logout_result)
    except RUN_ERRORS as error:
        result.update(actual="error", reason=reason(error))
    result["passed"] = result["actual"] == result["expected"]
    if not result["passed"]:
        print(result)
    return result


def report(profiles, results, logout_result, aa_count):
    output = Path("target/agid")
    output.mkdir(parents=True, exist_ok=True)
    failures = [r["id"] for r in results if not r["passed"]]
    ok = not failures and logout_result["passed"] and all(p["ok"] for p in profiles)
    data = {
        "profiles": profiles,
        "responses": results,
        "logout": logout_result,
        "attributeAuthorityNotApplicable": aa_count,
        "ok": ok,
    }
    (output / "results.json").write_text(json.dumps(data, indent=2) + "\n")
    lines = [
        "## SPID SAML Check 2.2.5 — Service Provider",
        "",
        "| Profile | Metadata | AuthnRequest | XSD | Status |",
        "| --- | ---: | ---: | ---: | --- |",
    ]
    for profile in profiles:
        counts = []
        for key in ("metadata", "request", "schemas"):
            group = profile.get(key, {})
            counts.append(f"{group['passed']}/{group['total']}" if group else "—")
        status = "PASS" if profile["ok"] else "FAIL"
        lines.append("| " + " | ".join([profile["profile"], *counts, status]) + " |")
    lines += [
        "",
        (
            f"Responses passed **{len(results) - len(failures)}/{len(results)}**. "
            f"Logout passed **{int(logout_result['passed'])}/1**."
        ),
        "",
        "Counts include strict checks once. See results.json for details.",
        f"Attribute Authority ({aa_count} cases) and production checks are outside this local SP run.",
    ]
    if failures:
        lines.append("\nFailed response cases — " + ", ".join(failures))
    if not logout_result["passed"]:
        lines.append("\nLogout failed — " + logout_result.get("reason", "case 1 did not authenticate"))
    summary = "\n".join(lines) + "\n"
    (output / "summary.md").write_text(summary)
    print(summary)
    return ok


def main(catalog):
    cases = catalog["responses"]
    ids = {test["id"] for test in cases}
    require(len(ids) == len(cases) == 108 and {"1", "1-NS"} <= ids, "Unexpected SP catalog")
    require([test["id"] for test in catalog["logout"]] == ["1"], "Unexpected logout catalog")
    profiles = []
    for realm, profile in [(PUBLIC, "spid-sp-public"), (PRIVATE, "spid-sp-private")]:
        print("Checking metadata and AuthnRequest for", profile)
        try:
            profiles.append(descriptors(realm, profile))
        except RUN_ERRORS as error:
            profiles.append({"profile": profile, "ok": False, "reason": reason(error)})
    # Complete first-broker login once per realm before running returning users in parallel.
    print("Running SP responses and logout")
    logout_result = {"id": "1", "passed": False}
    first = [test for test in cases if test["id"] in {"1", "1-NS"}]
    results = [execute(test, logout_result) for test in first]
    with ThreadPoolExecutor(max_workers=5) as pool:
        results += list(pool.map(execute, [test for test in cases if test not in first]))
    return report(profiles, results, logout_result, catalog["attributeAuthority"])


if __name__ == "__main__":
    sys.exit(0 if main(json.loads(Path(sys.argv[2]).read_text())) else 1)
