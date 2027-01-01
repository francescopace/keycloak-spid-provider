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

import java.io.IOException;
import java.util.Arrays;
import java.util.List;

import org.jboss.logging.Logger;
import org.keycloak.broker.saml.SAMLIdentityProviderConfig;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.saml.SamlPrincipalType;
import org.keycloak.saml.common.constants.JBossSAMLURIConstants;
import org.keycloak.util.JsonSerialization;

public class SpidIdentityProviderConfig extends SAMLIdentityProviderConfig {
    private static final Logger LOG = Logger.getLogger(SpidIdentityProviderConfig.class);

    public static final String ORGANIZATION_NAMES = "organizationNames";
    public static final String ORGANIZATION_DISPLAY_NAMES = "organizationDisplayNames";
    public static final String ORGANIZATION_URLS = "organizationUrls";
    public static final String OTHER_CONTACT_SP_PRIVATE = "otherContactIsSpPrivate";
    public static final String OTHER_CONTACT_IPA_CODE = "otherContactIpaCode";
    public static final String OTHER_CONTACT_VAT_NUMBER = "otherContactVatNumber";
    public static final String OTHER_CONTACT_FISCAL_CODE = "otherContactFiscalCode";
    public static final String OTHER_CONTACT_COMPANY = "otherContactCompany";
    public static final String OTHER_CONTACT_PHONE = "otherContactPhone";
    public static final String OTHER_CONTACT_EMAIL = "otherContactEmail";
    public static final String BILLING_CONTACT_COMPANY = "billingContactCompany";
    public static final String BILLING_CONTACT_PHONE = "billingContactPhone";
    public static final String BILLING_CONTACT_EMAIL = "billingContactEmail";
    // Cessionario Committente Extension
    public static final String BILLING_ID_PAESE = "billingIdPaese";
    public static final String BILLING_ID_CODICE = "billingIdCodice";
    public static final String BILLING_CODICE_FISCALE = "billingCodiceFiscale";
    public static final String BILLING_ANAGRAFICA_DENOMINAZIONE = "billingAnagraficaDenominazione";
    public static final String BILLING_ANAGRAFICA_NOME = "billingAnagraficaNome";
    public static final String BILLING_ANAGRAFICA_COGNOME = "billingAnagraficaCognome";
    public static final String BILLING_ANAGRAFICA_TITOLO = "billingAnagraficaTitolo";
    public static final String BILLING_ANAGRAFICA_CODICE_EORI = "billingAnagraficaCodiceEORI";
    public static final String BILLING_SEDE_INDIRIZZO = "billingSedeIndirizzo";
    public static final String BILLING_SEDE_NUMERO_CIVICO = "billingSedeNumeroCivico";
    public static final String BILLING_SEDE_CAP = "billingSedeCap";
    public static final String BILLING_SEDE_COMUNE = "billingSedeComune";
    public static final String BILLING_SEDE_PROVINCIA = "billingSedeProvincia";
    public static final String BILLING_SEDE_NAZIONE = "billingSedeNazione";
    public static final String BILLING_TERZO_INTERMEDIARIO_SOGGETTO_EMITTENTE = "billingTerzoIntermediarioSoggettoEmittente";

    static final int DEFAULT_ATTRIBUTE_CONSUMING_SERVICE_INDEX = 1;
    static final List<String> SIGNATURE_ALGORITHMS = List.of("RSA_SHA256", "RSA_SHA512");
    static final List<String> LEVELS = List.of(
            "https://www.spid.gov.it/SpidL1",
            "https://www.spid.gov.it/SpidL2",
            "https://www.spid.gov.it/SpidL3");

    public SpidIdentityProviderConfig() {
    }

    public SpidIdentityProviderConfig(IdentityProviderModel identityProviderModel) {
        super(identityProviderModel);
    }

    // Both the native AuthnRequest builder and our metadata exporter read this value.
    @Override
    public Integer getAttributeConsumingServiceIndex() {
        if (getConfig().get(ATTRIBUTE_CONSUMING_SERVICE_INDEX) == null) {
            return DEFAULT_ATTRIBUTE_CONSUMING_SERVICE_INDEX;
        }
        return super.getAttributeConsumingServiceIndex();
    }

    @Override
    public void validate(RealmModel realm) {
        // The metadata file is a one-time input from the creation form, never a stored setting.
        String xml = getConfig().remove(SpidIdentityProviderFactory.METADATA_FILE);
        boolean importing = xml != null && !xml.isBlank();
        if (importing) {
            if (!SpidIdentityProviderFactory.PROVIDER_ID.equals(getProviderId()) || getInternalId() != null) {
                throw new IllegalArgumentException("Only a new saml-spid provider can import an IdP metadata file");
            }
            importMetadata(xml);
        }
        super.validate(realm);
        if (isEnabled() || importing) {
            validateSpid();
        }
        if (importing) {
            setEnabled(false);
        }
    }

    private void importMetadata(String xml) {
        try {
            // RHBK's file parser does not require a session or make remote requests.
            var imported = SpidIdentityProviderFactory.parseMetadata(null, xml);
            if (imported.isEmpty()) {
                throw new IllegalArgumentException();
            }
            getConfig().putAll(imported);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("Expected SAML metadata for an identity provider", e);
        }
        // The generic creation form requires OAuth placeholders even for SAML.
        getConfig().remove("clientId");
        getConfig().remove("clientSecret");
    }

    /** Existing realms may not have passed through the current admin form. */
    public boolean checkSpidConfiguration() {
        try {
            validateSpid();
            return true;
        } catch (IllegalArgumentException ex) {
            LOG.warnf("Invalid configuration for SPID alias '%s': %s", getAlias(), ex.getMessage());
            return false;
        }
    }

    void validateSpid() {
        if (!isValidateSignature() || !isWantAssertionsSigned() || !isWantAuthnRequestsSigned()) {
            throw new IllegalArgumentException("SPID requires signed authentication requests, signed assertions and signature validation");
        }
        if (!isSignSpMetadata()) {
            throw new IllegalArgumentException("SPID requires signed service provider metadata");
        }
        // An omitted algorithm uses the native SAML broker's RSA_SHA256 default.
        String algorithm = getSignatureAlgorithm();
        if (algorithm != null && !SIGNATURE_ALGORITHMS.contains(algorithm)) {
            throw new IllegalArgumentException("SPID requires RSA_SHA256 or RSA_SHA512 for signatureAlgorithm");
        }
        // Keycloak gives the artifact binding precedence over POST for responses.
        if (!isPostBindingResponse() || isArtifactBindingResponse()) {
            throw new IllegalArgumentException("SPID requires HTTP POST for authentication responses");
        }
        // The native broker defaults to a persistent NameID when the format is missing.
        if (!JBossSAMLURIConstants.NAMEID_FORMAT_TRANSIENT.get().equals(getNameIDPolicyFormat())) {
            throw new IllegalArgumentException("SPID requires a transient NameID");
        }
        if (getPrincipalType() == SamlPrincipalType.SUBJECT) {
            throw new IllegalArgumentException("A transient NameID requires an attribute principal");
        }
        if (getPrincipalAttribute() == null || getPrincipalAttribute().isBlank()) {
            throw new IllegalArgumentException("SPID requires a non-blank principal attribute");
        }
        String rawIndex = getConfig().get(ATTRIBUTE_CONSUMING_SERVICE_INDEX);
        Integer index = getAttributeConsumingServiceIndex();
        if (index == null || index > 65535 || (rawIndex != null && !rawIndex.matches("[0-9]+"))) {
            throw new IllegalArgumentException("Attribute consuming service index must be an integer from 0 to 65535");
        }
        // The native broker tries to parse every entry returned by getSigningCertificates().
        String[] certificates = getSigningCertificates();
        if (certificates.length == 0 || Arrays.stream(certificates).anyMatch(String::isBlank)) {
            throw new IllegalArgumentException("SPID requires signingCertificate to contain at least one certificate and no blank entries");
        }
        // Keycloak falls back to the realm issuer only for an absent or empty SP ID.
        String entityId = getEntityId();
        if (entityId != null && !entityId.isEmpty() && entityId.isBlank()) {
            throw new IllegalArgumentException("SPID entityId cannot contain only whitespace");
        }
        if (getIdpEntityId() == null || getIdpEntityId().isBlank()) {
            throw new IllegalArgumentException("SPID requires the IdP entity ID");
        }
        if (getSingleSignOnServiceUrl() == null || getSingleSignOnServiceUrl().isBlank()) {
            throw new IllegalArgumentException("SPID requires a non-blank singleSignOnServiceUrl");
        }
        String comparison = getConfig().getOrDefault(AUTHN_CONTEXT_COMPARISON_TYPE, "exact");
        if (!"exact".equals(comparison) && !"minimum".equals(comparison)) {
            throw new IllegalArgumentException("SPID supports exact or minimum authentication levels");
        }
        // SAML allows class references or declaration references. SPID needs the class reference.
        String declarations = getAuthnContextDeclRefs();
        if (declarations != null && !"[]".equals(declarations)) {
            if (!declarations.isBlank() && !declarations.matches("\\s*\\[\\s*\\]\\s*")) {
                throw new IllegalArgumentException("SPID requires empty authnContextDeclRefs");
            }
            // The native broker parses non-empty strings as JSON, including whitespace.
            setAuthnContextDeclRefs("[]");
        }
        // The generic console submits a single edited URI as a JSON string.
        // The native SAML broker reads a JSON array, including for a single level.
        String refs = getAuthnContextClassRefs();
        for (String level : LEVELS) {
            if (level.equals(refs) || ("\"" + level + "\"").equals(refs)) {
                setAuthnContextClassRefs("[\"" + level + "\"]");
                break;
            }
        }
        String level = requestedLevel();
        if (!isForceAuthn() && !LEVELS.getFirst().equals(level)) {
            throw new IllegalArgumentException("SPID requires ForceAuthn for SpidL2 and SpidL3");
        }
    }

    String requestedLevel() {
        String json = getAuthnContextClassRefs();
        try {
            String[] levels = json == null ? null : JsonSerialization.readValue(json, String[].class);
            if (levels != null && levels.length == 1 && levels[0] != null && LEVELS.contains(levels[0])) {
                return levels[0];
            }
        } catch (IOException e) {
            throw new IllegalArgumentException("Expected a JSON array containing one SPID level URI", e);
        }
        throw new IllegalArgumentException("Provide exactly one valid SPID level URI (SpidL1, SpidL2 or SpidL3)");
    }

    public String getOrganizationNames() {
        return getConfig().get(ORGANIZATION_NAMES);
    }

    public void setOrganizationNames(String organizationNames) {
        getConfig().put(ORGANIZATION_NAMES, organizationNames);
    }

    public String getOrganizationDisplayNames() {
        return getConfig().get(ORGANIZATION_DISPLAY_NAMES);
    }

    public void setOrganizationDisplayNames(String organizationDisplayNames) {
        getConfig().put(ORGANIZATION_DISPLAY_NAMES, organizationDisplayNames);
    }

    public String getOrganizationUrls() {
        return getConfig().get(ORGANIZATION_URLS);
    }

    public void setOrganizationUrls(String organizationUrls) {
        getConfig().put(ORGANIZATION_URLS, organizationUrls);
    }

    public boolean isSpPrivate() {
        return Boolean.valueOf(getConfig().get(OTHER_CONTACT_SP_PRIVATE));
    }

    public void setSpPrivate(boolean isPrivate) {
        getConfig().put(OTHER_CONTACT_SP_PRIVATE, String.valueOf(isPrivate));
    }

    public String getIpaCode() {
        return getConfig().get(OTHER_CONTACT_IPA_CODE);
    }

    public void setIpaCode(String ipaCode) {
        getConfig().put(OTHER_CONTACT_IPA_CODE, ipaCode);
    }

    public String getVatNumber() {
        return getConfig().get(OTHER_CONTACT_VAT_NUMBER);
    }

    public void setVatNumber(String vatNumber) {
        getConfig().put(OTHER_CONTACT_VAT_NUMBER, vatNumber);
    }

    public String getFiscalCode() {
        return getConfig().get(OTHER_CONTACT_FISCAL_CODE);
    }

    public void setFiscalCode(String fiscalCode) {
        getConfig().put(OTHER_CONTACT_FISCAL_CODE, fiscalCode);
    }

    public String getOtherContactEmail() {
        return getConfig().get(OTHER_CONTACT_EMAIL);
    }

    public String getOtherContactCompany() {
        return getConfig().get(OTHER_CONTACT_COMPANY);
    }

    public String getOtherContactPhone() {
        return getConfig().get(OTHER_CONTACT_PHONE);
    }

    public void setOtherContactEmail(String contactEmail) {
        getConfig().put(OTHER_CONTACT_EMAIL, contactEmail);
    }

    public void setOtherContactCompany(String contactCompany) {
        getConfig().put(OTHER_CONTACT_COMPANY, contactCompany);
    }

    public void setOtherContactPhone(String contactPhone) {
        getConfig().put(OTHER_CONTACT_PHONE, contactPhone);
    }

    public String getBillingContactEmail() {
        return getConfig().get(BILLING_CONTACT_EMAIL);
    }

    public String getBillingContactCompany() {
        return getConfig().get(BILLING_CONTACT_COMPANY);
    }

    public String getBillingContactPhone() {
        return getConfig().get(BILLING_CONTACT_PHONE);
    }

    public void setBillingContactEmail(String contactEmail) {
        getConfig().put(BILLING_CONTACT_EMAIL, contactEmail);
    }

    public void setBillingContactCompany(String contactCompany) {
        getConfig().put(BILLING_CONTACT_COMPANY, contactCompany);
    }

    public void setBillingContactPhone(String contactPhone) {
        getConfig().put(BILLING_CONTACT_PHONE, contactPhone);
    }

    public String getBillingIdPaese() {
        return getConfig().get(BILLING_ID_PAESE);
    }

    public void setBillingIdPaese(String billingIdPaese) {
        getConfig().put(BILLING_ID_PAESE, billingIdPaese);
    }

    public String getBillingIdCodice() {
        return getConfig().get(BILLING_ID_CODICE);
    }

    public void setBillingIdCodice(String billingIdCodice) {
        getConfig().put(BILLING_ID_CODICE, billingIdCodice);
    }

    public String getBillingAnagraficaDenominazione() {
        return getConfig().get(BILLING_ANAGRAFICA_DENOMINAZIONE);
    }

    public void setBillingAnagraficaDenominazione(String billingAnagraficaDenominazione) {
        getConfig().put(BILLING_ANAGRAFICA_DENOMINAZIONE, billingAnagraficaDenominazione);
    }

    public String getBillingSedeIndirizzo() {
        return getConfig().get(BILLING_SEDE_INDIRIZZO);
    }

    public void setBillingSedeIndirizzo(String billingSedeIndirizzo) {
        getConfig().put(BILLING_SEDE_INDIRIZZO, billingSedeIndirizzo);
    }

    public String getBillingSedeNumeroCivico() {
        return getConfig().get(BILLING_SEDE_NUMERO_CIVICO);
    }

    public void setBillingSedeNumeroCivico(String billingSedeNumeroCivico) {
        getConfig().put(BILLING_SEDE_NUMERO_CIVICO, billingSedeNumeroCivico);
    }

    public String getBillingSedeCap() {
        return getConfig().get(BILLING_SEDE_CAP);
    }

    public void setBillingSedeCap(String billingSedeCap) {
        getConfig().put(BILLING_SEDE_CAP, billingSedeCap);
    }

    public String getBillingSedeComune() {
        return getConfig().get(BILLING_SEDE_COMUNE);
    }

    public void setBillingSedeComune(String billingSedeComune) {
        getConfig().put(BILLING_SEDE_COMUNE, billingSedeComune);
    }

    public String getBillingSedeProvincia() {
        return getConfig().get(BILLING_SEDE_PROVINCIA);
    }

    public void setBillingSedeProvincia(String billingSedeProvincia) {
        getConfig().put(BILLING_SEDE_PROVINCIA, billingSedeProvincia);
    }

    public String getBillingSedeNazione() {
        return getConfig().get(BILLING_SEDE_NAZIONE);
    }

    public void setBillingSedeNazione(String billingSedeNazione) {
        getConfig().put(BILLING_SEDE_NAZIONE, billingSedeNazione);
    }

    public String getBillingTerzoIntermediarioSoggettoEmittente() {
        return getConfig().get(BILLING_TERZO_INTERMEDIARIO_SOGGETTO_EMITTENTE);
    }

    public void setBillingTerzoIntermediarioSoggettoEmittente(String billingTerzoIntermediarioSoggettoEmittente) {
        getConfig().put(BILLING_TERZO_INTERMEDIARIO_SOGGETTO_EMITTENTE, billingTerzoIntermediarioSoggettoEmittente);
    }

    public String getBillingCodiceFiscale() {
        return getConfig().get(BILLING_CODICE_FISCALE);
    }

    public void setBillingCodiceFiscale(String billingCodiceFiscale) {
        getConfig().put(BILLING_CODICE_FISCALE, billingCodiceFiscale);
    }

    public String getBillingAnagraficaNome() {
        return getConfig().get(BILLING_ANAGRAFICA_NOME);
    }

    public void setBillingAnagraficaNome(String billingAnagraficaNome) {
        getConfig().put(BILLING_ANAGRAFICA_NOME, billingAnagraficaNome);
    }

    public String getBillingAnagraficaCognome() {
        return getConfig().get(BILLING_ANAGRAFICA_COGNOME);
    }

    public void setBillingAnagraficaCognome(String billingAnagraficaCognome) {
        getConfig().put(BILLING_ANAGRAFICA_COGNOME, billingAnagraficaCognome);
    }

    public String getBillingAnagraficaTitolo() {
        return getConfig().get(BILLING_ANAGRAFICA_TITOLO);
    }

    public void setBillingAnagraficaTitolo(String billingAnagraficaTitolo) {
        getConfig().put(BILLING_ANAGRAFICA_TITOLO, billingAnagraficaTitolo);
    }

    public String getBillingAnagraficaCodiceEORI() {
        return getConfig().get(BILLING_ANAGRAFICA_CODICE_EORI);
    }

    public void setBillingAnagraficaCodiceEORI(String billingAnagraficaCodiceEORI) {
        getConfig().put(BILLING_ANAGRAFICA_CODICE_EORI, billingAnagraficaCodiceEORI);
    }
}
