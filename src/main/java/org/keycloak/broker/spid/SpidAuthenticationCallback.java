package org.keycloak.broker.spid;

import java.time.Instant;

import jakarta.ws.rs.core.Response;

import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.UserAuthenticationIdentityProvider;
import org.keycloak.broker.provider.UserAuthenticationIdentityProvider.AuthenticationCallback;
import org.keycloak.broker.saml.SAMLEndpoint;
import org.keycloak.broker.spid.mappers.SpidUsernameTemplateMapper.MappingException;
import org.keycloak.dom.saml.v2.protocol.ResponseType;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Keycloak's SAMLEndpoint verifies the message, decrypts and verifies the assertion,
 * then calls authenticated before any linking, mapping or user creation takes place.
 */
record SpidAuthenticationCallback(AuthenticationCallback delegate, SpidIdentityProviderConfig config,
                                  EventBuilder event) implements AuthenticationCallback {
    @Override
    public Response authenticated(BrokeredIdentityContext context) {
        var response = (ResponseType) context.getContextData().get(SAMLEndpoint.SAML_LOGIN_RESPONSE);
        String error = SpidResponseValidator.validate(response, config, context.getAuthenticationSession(), Instant.now());
        if (error != null) {
            return reject(Errors.INVALID_SAML_RESPONSE, error);
        }
        try {
            return delegate.authenticated(context);
        } catch (MappingException ex) {
            return reject(Errors.IDENTITY_PROVIDER_ERROR, ex.getMessageCode());
        }
    }

    private Response reject(String error, String reason) {
        // Identify the broker and failed check without logging signed attributes or XML.
        event.event(EventType.IDENTITY_PROVIDER_RESPONSE)
                .detail(Details.IDENTITY_PROVIDER, config.getAlias())
                .detail(Details.REASON, reason)
                .error(error);
        return delegate.error(config, reason);
    }

    @Override
    public AuthenticationSessionModel getAndVerifyAuthenticationSession(String code) {
        return delegate.getAndVerifyAuthenticationSession(code);
    }

    @Override
    public Response cancelled(IdentityProviderModel model) {
        return delegate.cancelled(model);
    }

    @Override
    public Response retryLogin(UserAuthenticationIdentityProvider<?> provider, AuthenticationSessionModel session) {
        return delegate.retryLogin(provider, session);
    }

    @Override
    public Response error(IdentityProviderModel model, String message) {
        return delegate.error(model, statusMessageKey(message));
    }

    static String statusMessageKey(String message) {
        // SAMLEndpoint supplies the IdP StatusMessage or Keycloak's generic error.
        if (message == null || Messages.IDENTITY_PROVIDER_UNEXPECTED_ERROR.equals(message)) {
            return Messages.IDENTITY_PROVIDER_UNEXPECTED_ERROR;
        }
        // Only codes 2–23 and 25 have a translation in both SPID bundles.
        if (message.matches("ErrorCode nr([2-9]|1[0-9]|2[0-3]|25)")) {
            return "SpidFault_" + message.replace(' ', '_');
        }
        return "SpidFault_unknown";
    }
}
