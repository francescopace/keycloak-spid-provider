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

import java.util.ArrayList;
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

    public static final String PROVIDER_ID = "saml-spid";
    public static final String LEGACY_PROVIDER_ID = "spid";
    public static final List<String> PROVIDER_IDS = List.of(PROVIDER_ID, LEGACY_PROVIDER_ID);
    static final String METADATA_FILE = "spidIdpMetadata";

    static final String LOCALIZED = "Comma-separated language|value pairs, e.g. it|Servizi,en|Services";
    static final String DEFAULT_LEVEL = "[\"https://www.spid.gov.it/SpidL2\"]";

    private DestinationValidator destinationValidator;

    @Override
    public String getName() {
        return "SAML-SPID";
    }

    @Override
    public SpidIdentityProvider create(KeycloakSession session, IdentityProviderModel model) {
        // Keycloak also creates the broker while closing an existing local session.
        return new SpidIdentityProvider(session, new SpidIdentityProviderConfig(model), destinationValidator);
    }

    @Override
    public SpidIdentityProviderConfig createConfig() {
        var model = new SpidIdentityProviderConfig();
        if (PROVIDER_ID.equals(getId())) {
            // The native editor otherwise initializes an empty reference as [""] and the service index as 0.
            model.setAuthnContextDeclRefs("[]");
            model.getConfig().put(ATTRIBUTE_CONSUMING_SERVICE_INDEX, Integer.toString(DEFAULT_ATTRIBUTE_CONSUMING_SERVICE_INDEX));
        }
        return model;
    }

    @Override
    public Map<String, String> parseConfig(KeycloakSession session, String metadata) {
        return parseMetadata(session, metadata);
    }

    static Map<String, String> parseMetadata(KeycloakSession session, String metadata) {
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
        var properties = new ArrayList<>(samlProperties());
        properties.addAll(List.of(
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
        ));
        return properties;
    }

    // RHBK uses a generic form for creation and the native SAML editor only for subsequent edits.
    List<ProviderConfigProperty> samlProperties() {
        return List.of(new ProviderConfigProperty(METADATA_FILE, "IdP metadata XML (initial setup)",
                "Upload trusted IdP metadata to create a disabled provider. Review SAML settings before enabling it.",
                FILE_TYPE, null));
    }

    static ProviderConfigProperty text(String name, String label) {
        return text(name, label, label, null);
    }

    static ProviderConfigProperty text(String name, String label, String help, String value) {
        return new ProviderConfigProperty(name, label, help, STRING_TYPE, value);
    }

    static ProviderConfigProperty flag(String name, String label, boolean value) {
        return new ProviderConfigProperty(name, label, label, BOOLEAN_TYPE, Boolean.toString(value));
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
