package org.keycloak.broker.spid;

import java.net.URI;

import org.keycloak.Config;
import org.keycloak.dom.saml.v2.assertion.NameIDType;
import org.keycloak.dom.saml.v2.protocol.AuthnRequestType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.protocol.saml.preprocessor.SamlAuthenticationPreprocessor;
import org.keycloak.saml.common.constants.JBossSAMLURIConstants;
import org.keycloak.sessions.AuthenticationSessionModel;

/** Adds the SPID qualifiers before Keycloak serializes and signs the SAML request. */
public final class SpidRequestPreprocessor implements SamlAuthenticationPreprocessor {
    static final String PENDING = "spid.pending";
    static final String ISSUED = "spid.issueInstant";
    static final String ACS = "spid.acs";
    static final String ISSUER = "spid.issuer";
    static final String ALIAS = "spid.alias";

    @Override
    public AuthnRequestType beforeSendingLoginRequest(AuthnRequestType request, AuthenticationSessionModel auth) {
        String alias = auth == null ? null : auth.getAuthNote(PENDING);
        if (alias == null) {
            return request;
        }
        auth.removeAuthNote(PENDING);
        qualifyIssuer(request.getIssuer());
        request.getNameIDPolicy().setSPNameQualifier(request.getIssuer().getValue());
        request.getIssueInstant().setFractionalSecond(null);
        auth.setClientNote(ALIAS, alias);
        auth.setClientNote(ISSUED, request.getIssueInstant().toXMLFormat());
        auth.setClientNote(ACS, request.getAssertionConsumerServiceURL().toString());
        auth.setClientNote(ISSUER, request.getIssuer().getValue());
        return request;
    }

    static void qualifyIssuer(NameIDType issuer) {
        issuer.setNameQualifier(issuer.getValue());
        issuer.setFormat(URI.create(JBossSAMLURIConstants.NAMEID_FORMAT_ENTITY.get()));
    }

    @Override public String getId() { return "spid"; }
    @Override public SamlAuthenticationPreprocessor create(KeycloakSession session) { return this; }
    @Override public void init(Config.Scope config) {}
    @Override public void postInit(KeycloakSessionFactory factory) {}
    @Override public void close() {}
}
