# Manual SPID SAML Check environment

This walkthrough uses [SPID SAML Check](https://github.com/italia/spid-saml-check) 1.10.4
on port 8443. The demo acts as a test identity provider (IdP). The validator lets you
inspect requests, check Service Provider (SP) metadata and send test responses to Keycloak.
It uses [spid-sp-test](https://github.com/italia/spid-sp-test) for the compliance checks.

Use Docker or Podman and a disposable RHBK 24 realm. The examples below assume
you have [installed the provider](../README.md#install-keycloak-spid-provider)
and started Keycloak on port 8080. Use test accounts only.

## Configure a custom host name for testing

The browser and the container must both be able to reach Keycloak at `http://spidsp:8080`.
If you run Keycloak and the browser on the same machine, add this entry to `/etc/hosts` if needed.

```text
127.0.0.1 spidsp
```

The Docker command below maps `spidsp` to the host gateway inside the container.
With Podman, use the gateway address that reaches the host from the container.
Use the same Keycloak host name in the browser, SP entity ID and metadata URL.

## Start SPID SAML Check

```shell
docker run --name spid-saml-check-idp-demo -it --add-host=spidsp:host-gateway -p 8443:8443 italia/spid-saml-check:1.10.4
```

Open [SPID SAML Check](https://localhost:8443) and leave the container running while you test.

## Test identity provider

Use the descriptor for the test you want to run.

| Test | IdP alias | Descriptor | Example |
| --- | --- | --- | --- |
| Login and logout | `privatespid` | [Demo](https://localhost:8443/demo/metadata.xml) | [privatespid.json](../spid-providers/resources/idp/test/privatespid.json) |
| Requests and responses | `spidtestidp` | [Validator](https://localhost:8443/metadata.xml) | [spidtestidp.json](../spid-providers/resources/idp/test/spidtestidp.json) |

Follow the [IdP configuration steps](../README.md#set-up-the-identity-providers) in the `my-spid` realm.
If you plan to run both tests, set `IDP=("test/privatespid" "test/spidtestidp")` in the provisioning script
so it creates both connections in one run.
Before importing either example, set its SP entity ID to `http://spidsp:8080/realms/my-spid`.
Copy the IdP entity ID, endpoints and signing certificate from its own descriptor.
Review the mappers, then enable the IdP you want to test.

## Register the SP metadata

1. Check the [SP metadata](../README.md#generating-and-configuring-service-provider-metadata) that Keycloak publishes.
2. Sign in to [SPID SAML Check](https://localhost:8443) with the demo credentials documented by the tool.
3. Enter `http://spidsp:8080/realms/my-spid/spid-sp-metadata` in *Metadata URL* and click *Download*.

Repeat these steps whenever you change the enabled IdPs or their metadata.

## Testing login and logout

1. Open the Keycloak [Account application](http://spidsp:8080/realms/my-spid/account/).
2. Click the SPID login button and select *SPID SAML Check (Private)* (`privatespid`).
3. Sign in with a level 2 test user from the [demo user list](https://localhost:8443/demo/users).
4. Check that the *Account* application displays the user data received from the IdP.
5. Sign out and check that Keycloak ends the session.

## Testing response codes

Enable the validator example (`spidtestidp`) and reload the SP metadata in the validator.
To test its organization and mapper settings in isolation, enable only this alias.

1. Open the [Account application](http://spidsp:8080/realms/my-spid/account/#/).
2. Click *Sign in* and select *SPID SAML Check (Public)*.
3. Choose a response in the validator and check the result in Keycloak.

![Response Check](img/response_check.png)

## Stop the container

Press Ctrl+C in the terminal running the container or run `docker stop spid-saml-check-idp-demo` in another terminal.

## Build a custom image

As an alternative to the published image, you can build SPID SAML Check from source.
The default branch may differ from version 1.10.4.
See the [project README](https://github.com/italia/spid-saml-check) for version-specific instructions.

```shell
git clone https://github.com/italia/spid-saml-check.git
cd spid-saml-check
docker build -t italia/spid-saml-check .
```

Use `italia/spid-saml-check` in place of `italia/spid-saml-check:1.10.4` in the [Docker command](#start-spid-saml-check).
