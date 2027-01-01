package org.keycloak.broker.spid;

import static org.keycloak.broker.spid.SpidIdentityProviderConfig.*;
import static org.keycloak.provider.ProviderConfigProperty.STRING_TYPE;
import static org.keycloak.provider.ProviderConfigProperty.TEXT_TYPE;

import java.util.ArrayList;
import java.util.List;

import org.keycloak.provider.ProviderConfigProperty;

/** Existing realms keep their provider ID, aliases and federated identities. */
public final class LegacySpidIdentityProviderFactory extends SpidIdentityProviderFactory {
    @Override
    public String getId() {
        return LEGACY_PROVIDER_ID;
    }

    @Override
    public String getName() {
        return "SPID (deprecated)";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        // The generic editor for "spid" does not include the native SAML fields.
        var properties = new ArrayList<ProviderConfigProperty>();
        properties.add(new ProviderConfigProperty(ENTITY_ID, "Service provider entity ID",
                "Use the same SP entity ID for every SPID provider.", STRING_TYPE, null));
        properties.add(new ProviderConfigProperty(IDP_ENTITY_ID, "Identity provider entity ID",
                "The entityID from the IdP metadata.", STRING_TYPE, null));
        properties.add(new ProviderConfigProperty(SINGLE_SIGN_ON_SERVICE_URL, "Single sign-on service URL",
                "Login endpoint from the IdP metadata.", STRING_TYPE, null));
        properties.add(new ProviderConfigProperty(SINGLE_LOGOUT_SERVICE_URL, "Single logout service URL",
                "Logout endpoint from the IdP metadata.", STRING_TYPE, null));
        properties.add(new ProviderConfigProperty(SIGNING_CERTIFICATE_KEY, "IdP signing certificates",
                "Base64 X.509 certificates, separated by commas for key rotation.", TEXT_TYPE, null));
        properties.add(new ProviderConfigProperty(ATTRIBUTE_CONSUMING_SERVICE_INDEX, "Attribute consuming service index",
                "Index of the attribute consuming service in the SP metadata.", STRING_TYPE, null));
        properties.add(new ProviderConfigProperty(ATTRIBUTE_CONSUMING_SERVICE_NAME, "Attribute consuming service names",
                "Comma-separated localized names, e.g. it|Servizi online,en|Online services.", STRING_TYPE, null));
        properties.addAll(super.getConfigProperties());
        return properties;
    }
}
