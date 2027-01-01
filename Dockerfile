ARG RHBK_IMAGE=registry.redhat.io/rhbk/keycloak-rhel9:24
FROM ${RHBK_IMAGE} AS builder

# Enable health and metrics support
ENV KC_HEALTH_ENABLED=true
ENV KC_METRICS_ENABLED=true

# Configure a database vendor
ENV KC_DB=dev-file

WORKDIR /opt/keycloak
# for demonstration purposes only, please make sure to use proper certificates in production instead
RUN keytool -genkeypair -storepass password -storetype PKCS12 -keyalg RSA -keysize 2048 -dname "CN=server" -alias server -ext "SAN:c=DNS:localhost,IP:127.0.0.1" -keystore conf/server.keystore

COPY --chown=keycloak:keycloak target/spid-provider.jar /opt/keycloak/providers/spid-provider.jar
COPY --chown=keycloak:keycloak theme/keycloak-spid-only/ /opt/keycloak/themes/keycloak-spid-only/

RUN /opt/keycloak/bin/kc.sh build

FROM ${RHBK_IMAGE}
COPY --from=builder /opt/keycloak/ /opt/keycloak/

EXPOSE 8080
EXPOSE 8443

# For PostgreSQL, select KC_DB=postgres before kc.sh build in the builder stage.
# Supply the database URL, credentials and hostname at runtime.
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
