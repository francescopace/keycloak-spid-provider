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

import static org.keycloak.broker.spid.SpidIdentityProviderConfig.*;
import static org.keycloak.provider.ProviderConfigProperty.*;

import java.util.List;
import java.util.Map;

import org.keycloak.Config.Scope;
import org.keycloak.broker.provider.AbstractIdentityProviderFactory;
import org.keycloak.broker.saml.SAMLIdentityProviderFactory;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.saml.common.constants.JBossSAMLURIConstants;
import org.keycloak.saml.validators.DestinationValidator;

public class SpidIdentityProviderFactory extends AbstractIdentityProviderFactory<SpidIdentityProvider> {

    public static final String PROVIDER_ID = "spid";

    private static final String LOCALIZED = "Comma-separated language|value pairs, e.g. it|Servizi,en|Services";
    private static final String DEFAULT_LEVEL = "[\"https://www.spid.gov.it/SpidL2\"]";

    private DestinationValidator destinationValidator;

    @Override
    public String getName() {
        return "SPID";
    }

    @Override
    public SpidIdentityProvider create(KeycloakSession session, IdentityProviderModel model) {
        // Keycloak also creates the broker while closing an existing local session.
        return new SpidIdentityProvider(session, new SpidIdentityProviderConfig(model), destinationValidator);
    }

    @Override
    public SpidIdentityProviderConfig createConfig() {
        return new SpidIdentityProviderConfig();
    }

    @Override
    public Map<String, String> parseConfig(KeycloakSession session, String metadata) {
        Map<String, String> config = new SAMLIdentityProviderFactory().parseConfig(session, metadata);
        if (!config.isEmpty()) {
            // SPID requires signed exchanges regardless of the IdP's WantAuthnRequestsSigned setting.
            config.put(VALIDATE_SIGNATURE, "true");
            config.put(WANT_ASSERTIONS_SIGNED, "true");
            config.put(WANT_AUTHN_REQUESTS_SIGNED, "true");
            config.put(SIGN_SP_METADATA, "true");
            config.put(POST_BINDING_RESPONSE, "true");
            config.put(FORCE_AUTHN, "true");
            config.put(NAME_ID_POLICY_FORMAT, JBossSAMLURIConstants.NAMEID_FORMAT_TRANSIENT.get());
            config.put(PRINCIPAL_TYPE, "ATTRIBUTE");
            config.put(PRINCIPAL_ATTRIBUTE, "fiscalNumber");
            config.put(AUTHN_CONTEXT_CLASS_REFS, DEFAULT_LEVEL);
            config.put(ATTRIBUTE_CONSUMING_SERVICE_INDEX, Integer.toString(DEFAULT_ATTRIBUTE_CONSUMING_SERVICE_INDEX));
        }
        return config;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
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
            text(ATTRIBUTE_CONSUMING_SERVICE_NAME, "Attribute consuming service names", LOCALIZED, null),
            text(ORGANIZATION_NAMES, "Organization names", LOCALIZED, null),
            text(ORGANIZATION_DISPLAY_NAMES, "Organization display names", LOCALIZED, null),
            text(ORGANIZATION_URLS, "Organization URLs", "Comma-separated pairs, e.g. it|https://example.it", null),
            flag(OTHER_CONTACT_SP_PRIVATE, "Private service provider", false),
            text(OTHER_CONTACT_IPA_CODE, "IPA code for public administrations"),
            text(OTHER_CONTACT_VAT_NUMBER, "Private SP VAT number"),
            text(OTHER_CONTACT_FISCAL_CODE, "Private SP fiscal code"),
            text(OTHER_CONTACT_COMPANY, "Technical contact company"),
            text(OTHER_CONTACT_EMAIL, "Technical contact email"),
            text(OTHER_CONTACT_PHONE, "Technical contact phone"),
            text(BILLING_CONTACT_COMPANY, "Billing contact company"),
            text(BILLING_CONTACT_EMAIL, "Billing contact email"),
            text(BILLING_CONTACT_PHONE, "Billing contact phone"),
            text(BILLING_ID_PAESE, "Billing VAT country"),
            text(BILLING_ID_CODICE, "Billing VAT number"),
            text(BILLING_CODICE_FISCALE, "Billing fiscal code"),
            text(BILLING_ANAGRAFICA_DENOMINAZIONE, "Billing organization",
                    "For an individual, enter the first and last name instead.", null),
            text(BILLING_ANAGRAFICA_NOME, "Billing first name"),
            text(BILLING_ANAGRAFICA_COGNOME, "Billing last name"),
            text(BILLING_ANAGRAFICA_TITOLO, "Billing title"),
            text(BILLING_ANAGRAFICA_CODICE_EORI, "Billing EORI code"),
            text(BILLING_SEDE_INDIRIZZO, "Billing street"),
            text(BILLING_SEDE_NUMERO_CIVICO, "Billing street number"),
            text(BILLING_SEDE_CAP, "Billing postal code"),
            text(BILLING_SEDE_COMUNE, "Billing municipality"),
            text(BILLING_SEDE_PROVINCIA, "Billing province"),
            text(BILLING_SEDE_NAZIONE, "Billing country"),
            text(BILLING_TERZO_INTERMEDIARIO_SOGGETTO_EMITTENTE, "Third-party invoice issuer")
        );
    }

    private static ProviderConfigProperty required(String name, String label, String help) {
        return required(name, label, help, null);
    }

    private static ProviderConfigProperty required(String name, String label, String help, String value) {
        return new ProviderConfigProperty(name, label, help, STRING_TYPE, value, false, true);
    }

    private static ProviderConfigProperty text(String name, String label) {
        return text(name, label, label, null);
    }

    private static ProviderConfigProperty text(String name, String label, String help, String value) {
        return new ProviderConfigProperty(name, label, help, STRING_TYPE, value);
    }

    private static ProviderConfigProperty flag(String name, String label, boolean value) {
        return new ProviderConfigProperty(name, label, label, BOOLEAN_TYPE, Boolean.toString(value));
    }

    private static ProviderConfigProperty choice(String name, String label, String... options) {
        return new ProviderConfigProperty(name, label, label, LIST_TYPE, options[0], options);
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public void init(Scope config) {
        super.init(config);
        this.destinationValidator = DestinationValidator.forProtocolMap(config.getArray("knownProtocols"));
    }
}
