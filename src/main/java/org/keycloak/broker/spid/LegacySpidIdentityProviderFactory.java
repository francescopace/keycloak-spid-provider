package org.keycloak.broker.spid;

import static org.keycloak.broker.spid.SpidIdentityProviderConfig.*;
import static org.keycloak.provider.ProviderConfigProperty.*;

import java.util.List;

import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.saml.common.constants.JBossSAMLURIConstants;

/** Keep existing realms editable. The generic "spid" editor has no native SAML fields. */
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
    List<ProviderConfigProperty> samlProperties() {
        return List.of(
            required(ENTITY_ID, "Service provider entity ID", "Use the same SP entity ID for every SPID provider."),
            required(IDP_ENTITY_ID, "Identity provider entity ID", "The entityID from the IdP metadata."),
            required(SINGLE_SIGN_ON_SERVICE_URL, "Single sign-on service URL", "Login endpoint from the IdP metadata."),
            text(SINGLE_LOGOUT_SERVICE_URL, "Single logout service URL"),
            new ProviderConfigProperty(SIGNING_CERTIFICATE_KEY, "IdP signing certificates",
                    "Base64 X.509 certificates, separated by commas for key rotation.", TEXT_TYPE, null, false, true),
            flag(VALIDATE_SIGNATURE, "Validate signatures", true),
            flag(WANT_ASSERTIONS_SIGNED, "Require signed assertions", true),
            flag(WANT_AUTHN_REQUESTS_SIGNED, "Sign authentication requests", true),
            flag(SIGN_SP_METADATA, "Sign SP metadata", true),
            choice(SIGNATURE_ALGORITHM, "Signature algorithm", SIGNATURE_ALGORITHMS.toArray(String[]::new)),
            choice(XML_SIG_KEY_INFO_KEY_NAME_TRANSFORMER, "SAML signature key name", "NONE", "KEY_ID", "CERT_SUBJECT"),
            flag(WANT_ASSERTIONS_ENCRYPTED, "Require encrypted assertions", false),
            flag(POST_BINDING_AUTHN_REQUEST, "HTTP POST for authentication requests", true),
            flag(POST_BINDING_RESPONSE, "HTTP POST for responses", true),
            flag(POST_BINDING_LOGOUT, "HTTP POST for logout", true),
            flag(BACKCHANNEL_SUPPORTED, "Backchannel logout", false),
            flag(FORCE_AUTHN, "Force authentication", true),
            flag(ALLOW_CREATE, "Allow creation of the name identifier", true),
            flag(LOGIN_HINT, "Pass login hint", false),
            required(NAME_ID_POLICY_FORMAT, "NameID policy format", "SPID requires a transient NameID.",
                    JBossSAMLURIConstants.NAMEID_FORMAT_TRANSIENT.get()),
            choice(PRINCIPAL_TYPE, "Principal type", "ATTRIBUTE", "FRIENDLY_ATTRIBUTE"),
            required(PRINCIPAL_ATTRIBUTE, "Principal attribute", "Attribute identifying the user at the IdP.", "fiscalNumber"),
            choice(AUTHN_CONTEXT_COMPARISON_TYPE, "SPID level comparison", "exact", "minimum"),
            required(AUTHN_CONTEXT_CLASS_REFS, "SPID level",
                    "Enter one URI. To accept L2 or higher, use https://www.spid.gov.it/SpidL2 with minimum comparison.",
                    DEFAULT_LEVEL),
            text(ALLOWED_CLOCK_SKEW, "Allowed clock skew",
                    "Tolerance in seconds for native SAML checks only. SPID time checks remain strict. Keep clocks synchronized.", "0"),
            text(ATTRIBUTE_CONSUMING_SERVICE_INDEX, "Attribute consuming service index",
                    "Use the same registered index for all enabled SPID providers in this realm.",
                    Integer.toString(DEFAULT_ATTRIBUTE_CONSUMING_SERVICE_INDEX)),
            text(ATTRIBUTE_CONSUMING_SERVICE_NAME, "Attribute consuming service names", LOCALIZED, null)
        );
    }

    private static ProviderConfigProperty required(String name, String label, String help) {
        return required(name, label, help, null);
    }

    private static ProviderConfigProperty required(String name, String label, String help, String value) {
        return new ProviderConfigProperty(name, label, help, STRING_TYPE, value, false, true);
    }

    private static ProviderConfigProperty choice(String name, String label, String... options) {
        return new ProviderConfigProperty(name, label, label, LIST_TYPE, options[0], options);
    }
}
