/*
 * Copyright 2016 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.keycloak.broker.spid;

import jakarta.ws.rs.ServiceUnavailableException;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;

import org.keycloak.broker.provider.AuthenticationRequest;
import org.keycloak.broker.provider.IdentityBrokerException;
import org.keycloak.broker.saml.SAMLIdentityProvider;
import org.keycloak.broker.spid.metadata.SpidMetadataExporter;
import org.keycloak.dom.saml.v2.protocol.LogoutRequestType;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.saml.SamlProtocolExtensionsAwareBuilder.NodeGenerator;
import org.keycloak.saml.common.exceptions.ConfigurationException;
import org.keycloak.saml.validators.DestinationValidator;

public class SpidIdentityProvider extends SAMLIdentityProvider {
    private final boolean configured;

    public SpidIdentityProvider(KeycloakSession session, SpidIdentityProviderConfig config,
                               DestinationValidator destinationValidator) {
        super(session, config, destinationValidator);
        configured = config.checkSpidConfiguration();
    }

    @Override
    public SpidIdentityProviderConfig getConfig() {
        return (SpidIdentityProviderConfig) super.getConfig();
    }

    @Override
    public Response performLogin(AuthenticationRequest request) {
        if (!configured) {
            throw new IdentityBrokerException("Invalid SPID configuration");
        }
        // Keycloak invokes all SAML preprocessors. Scope ours to this invocation.
        var auth = request.getAuthenticationSession();
        auth.setAuthNote(SpidRequestPreprocessor.PENDING, getConfig().getAlias());
        try {
            Response response = super.performLogin(request);
            if (auth.getAuthNote(SpidRequestPreprocessor.PENDING) != null) {
                throw new IdentityBrokerException("SPID request preprocessor was not invoked");
            }
            return response;
        } finally {
            auth.removeAuthNote(SpidRequestPreprocessor.PENDING);
        }
    }

    @Override
    public Object callback(RealmModel realm, AuthenticationCallback callback, EventBuilder event) {
        if (!configured) {
            throw new ServiceUnavailableException("Invalid SPID configuration");
        }
        return super.callback(realm, new SpidAuthenticationCallback(callback, getConfig(), event), event);
    }

    // Let Keycloak finish local logout even if a migrated IdP can no longer be contacted safely.
    @Override
    public Response keycloakInitiatedBrowserLogout(KeycloakSession session, UserSessionModel userSession,
                                                   UriInfo uriInfo, RealmModel realm) {
        return configured ? super.keycloakInitiatedBrowserLogout(session, userSession, uriInfo, realm) : null;
    }

    @Override
    public void backchannelLogout(KeycloakSession session, UserSessionModel userSession, UriInfo uriInfo, RealmModel realm) {
        if (configured) {
            super.backchannelLogout(session, userSession, uriInfo, realm);
        }
    }

    @Override
    protected LogoutRequestType buildLogoutRequest(UserSessionModel userSession, UriInfo uriInfo, RealmModel realm,
                                                   String url, NodeGenerator... extensions) throws ConfigurationException {
        var request = super.buildLogoutRequest(userSession, uriInfo, realm, url, extensions);
        SpidRequestPreprocessor.qualifyIssuer(request.getIssuer());
        return request;
    }

    @Override
    public Response export(UriInfo uriInfo, RealmModel realm, String format) {
        if (!configured) {
            throw new ServiceUnavailableException("Invalid SPID configuration");
        }
        return SpidMetadataExporter.export(session, uriInfo, realm, getConfig());
    }
}
