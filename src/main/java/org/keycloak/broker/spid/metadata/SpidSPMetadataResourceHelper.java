package org.keycloak.broker.spid.metadata;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.function.BiConsumer;

import org.jboss.logging.Logger;
import org.keycloak.broker.spid.SpidIdentityProviderConfig;
import org.keycloak.dom.saml.v2.metadata.AttributeConsumingServiceType;
import org.keycloak.dom.saml.v2.metadata.ContactType;
import org.keycloak.dom.saml.v2.metadata.ContactTypeType;
import org.keycloak.dom.saml.v2.metadata.EntityDescriptorType;
import org.keycloak.dom.saml.v2.metadata.ExtensionsType;
import org.keycloak.dom.saml.v2.metadata.LocalizedNameType;
import org.keycloak.dom.saml.v2.metadata.LocalizedURIType;
import org.keycloak.dom.saml.v2.metadata.OrganizationType;
import org.keycloak.dom.saml.v2.metadata.SPSSODescriptorType;
import org.keycloak.saml.common.exceptions.ConfigurationException;
import org.keycloak.saml.common.util.DocumentUtil;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

public class SpidSPMetadataResourceHelper {

    private static final Logger logger = Logger.getLogger(SpidSPMetadataResourceHelper.class);
    private static final String XMLNS_NS = "http://www.w3.org/2000/xmlns/";
    private static final String SPID_METADATA_EXTENSIONS_NS = "https://spid.gov.it/saml-extensions";
    private static final String FPA_METADATA_EXTENSIONS_NS = "https://spid.gov.it/invoicing-extensions";

    private static final String FPA_QUALIFIED_NAME = "xmlns:fpa";

    void addAttributeService(SPSSODescriptorType sp, SpidIdentityProviderConfig config, String locale) {
        AttributeConsumingServiceType service = new AttributeConsumingServiceType(config.getAttributeConsumingServiceIndex());
        service.setIsDefault(true);
        localized(config.getAttributeConsumingServiceName(), locale,
                (language, value) -> service.addServiceName(name(language, value)));
        sp.addAttributeConsumerService(service);
    }

    private static void localized(String values, String defaultLocale, BiConsumer<String, String> consumer) {
        if (isBlank(values)) {
            return;
        }
        for (String item : values.split(",")) {
            String[] parts = item.split("\\|", 2);
            String locale = parts.length == 2 ? parts[0].trim() : defaultLocale;
            String value = parts[parts.length - 1].trim();
            if (isNotBlank(locale) && !value.isEmpty()) {
                consumer.accept(locale, value);
            }
        }
    }

    private static LocalizedNameType name(String language, String value) {
        LocalizedNameType name = new LocalizedNameType(language);
        name.setValue(value);
        return name;
    }

    void addOrganizationAndContacts(EntityDescriptorType descriptor, SpidIdentityProviderConfig config)
            throws ConfigurationException {
        if (isBlank(config.getOrganizationNames()) && isBlank(config.getOrganizationDisplayNames())
                && isBlank(config.getOrganizationUrls())) {
            return;
        }

        OrganizationType organization = new OrganizationType();
        localized(config.getOrganizationNames(), null,
                (locale, value) -> organization.addOrganizationName(name(locale, value)));
        localized(config.getOrganizationDisplayNames(), null,
                (locale, value) -> organization.addOrganizationDisplayName(name(locale, value)));
        localized(config.getOrganizationUrls(), null, (locale, value) -> {
            try {
                LocalizedURIType url = new LocalizedURIType(locale);
                url.setValue(new URI(value));
                organization.addOrganizationURL(url);
            } catch (URISyntaxException e) {
                logger.warn("Ignoring malformed organization URL in SPID metadata");
            }
        });
        descriptor.setOrganization(organization);

        ContactType other = contact(ContactTypeType.OTHER, config.getOtherContactCompany(),
                config.getOtherContactEmail(), config.getOtherContactPhone());
        if (other != null) {
            ExtensionsType extensions = new ExtensionsType();
            Document document = DocumentUtil.createDocument();
            if (config.isSpPrivate()) {
                if (isNotBlank(config.getVatNumber())) {
                    extensions.addExtension(spidElement(document, "VATNumber", config.getVatNumber()));
                }
                if (isNotBlank(config.getFiscalCode())) {
                    extensions.addExtension(spidElement(document, "FiscalCode", config.getFiscalCode()));
                }
                extensions.addExtension(spidElement(document, "Private", null));
            } else {
                if (isNotBlank(config.getIpaCode())) {
                    extensions.addExtension(spidElement(document, "IPACode", config.getIpaCode()));
                }
                extensions.addExtension(spidElement(document, "Public", null));
            }
            other.setExtensions(extensions);
            descriptor.addContactPerson(other);
        }

        ContactType billing = contact(ContactTypeType.BILLING, config.getBillingContactCompany(),
                config.getBillingContactEmail(), config.getBillingContactPhone());
        if (billing != null) {
            addCessionarioCommittente(billing, config);
            addTerzoIntermediarioSoggettoEmittente(billing, config);
            descriptor.addContactPerson(billing);
        }
    }

    private static ContactType contact(ContactTypeType type, String company, String email, String phone) {
        if (isBlank(company) && isBlank(email) && isBlank(phone)) {
            return null;
        }
        ContactType contact = new ContactType(type);
        if (isNotBlank(company)) {
            contact.setCompany(company);
        }
        if (isNotBlank(email)) {
            contact.addEmailAddress(email);
        }
        if (isNotBlank(phone)) {
            contact.addTelephone(phone);
        }
        return contact;
    }

    private static Element spidElement(Document document, String name, String value) {
        Element element = document.createElementNS(SPID_METADATA_EXTENSIONS_NS, "spid:" + name);
        element.setAttributeNS(XMLNS_NS, "xmlns:spid", SPID_METADATA_EXTENSIONS_NS);
        element.setTextContent(value);
        return element;
    }

    /**
     * <p>
     * Java class for CessionarioCommittente extension.
     *
     * <p>
     * The following schema fragment shows an example content of this section:
     * 
     * 
     * <pre>
     * &lt;md:Extensions xmlns:fpa="https://spid.gov.it/invoicing-extensions">
     *  &lt;fpa:CessionarioCommittente>
     *    &lt;fpa:DatiAnagrafici>
     *      &lt;fpa:IdFiscaleIVA>
     *        &lt;fpa:IdPaese>IT&lt;/fpa:IdPaese>
     *        &lt;fpa:IdCodice>+390123456789&lt;/fpa:IdCodice>
     *      &lt;/fpa:IdFiscaleIVA>
     *      &lt;fpa:CodiceFiscale>
     *          RSSMRA80A01H501U
     *      &lt;/fpa:CodiceFiscale>
     *      &lt;fpa:Anagrafica>
     *         &lt;fpa:Nome>Mario&lt;/fpa:Nome>
     *         &lt;fpa:Cognome>Rossi&lt;/fpa:Cognome>
     *         &lt;fpa:Titolo>Doctor&lt;/fpa:Titolo>
     *         &lt;fpa:CodEORI>IT01234567890&lt;/fpa:CodEORI>
     *      &lt;/fpa:Anagrafica>
     *    &lt;/fpa:DatiAnagrafici>
     *    &lt;fpa:Sede>
     *      &lt;fpa:Indirizzo>via [...]&lt;/fpa:Indirizzo>
     *      &lt;fpa:NumeroCivico>99&lt;/fpa:NumeroCivico>
     *      &lt;fpa:CAP>12345&lt;/fpa:CAP>
     *      &lt;fpa:Comune>nome_citta&lt;/fpa:Comune>
     *      &lt;fpa:Provincia>XY&lt;/fpa:Provincia>
     *      &lt;fpa:Nazione>IT&lt;/fpa:Nazione>
     *    &lt;/fpa:Sede>
     *  &lt;/fpa:CessionarioCommittente>
     * &lt;/md:Extensions>
     * </pre>
     * 
     * @param billingContactPerson Billing XML Element
     * @param config               IDPConfiguration
     * @throws ConfigurationException when there are issues with the configuration
     */
    public void addCessionarioCommittente(ContactType billingContactPerson, SpidIdentityProviderConfig config)
            throws ConfigurationException {

        // Extensions
        if (billingContactPerson.getExtensions() == null) {
            billingContactPerson.setExtensions(new ExtensionsType());
        }

        Document document = DocumentUtil.createDocument();
        /*
         * Main section logic as stated in Page 5 of the document below:
         */
        // https://www.agid.gov.it/sites/default/files/repository_files/spid-avviso-n29v3-specifiche_sp_pubblici_e_privati_0.pdf

        // Create the root CessionarioCommittente element
        Element cessionarioCommittenteExtension = createFPAElement("fpa:CessionarioCommittente", document);
        // Create the DatiAnagrafici element
        Element datiAnagrafici = createFPAElement("fpa:DatiAnagrafici", document);
        cessionarioCommittenteExtension.appendChild(datiAnagrafici);
        // Avviso 29 accepts a fiscal code alone, without an empty VAT identifier.
        if (isNotBlank(config.getBillingIdPaese()) && isNotBlank(config.getBillingIdCodice())) {
            Element vat = createFPAElement("fpa:IdFiscaleIVA", document);
            vat.appendChild(createFPAElement("fpa:IdPaese", document, config.getBillingIdPaese()));
            vat.appendChild(createFPAElement("fpa:IdCodice", document, config.getBillingIdCodice()));
            datiAnagrafici.appendChild(vat);
        }
        if (isNotBlank(config.getBillingCodiceFiscale())) {
            // Create the CodiceFiscale element
            Element codiceFiscale = createFPAElement("fpa:CodiceFiscale", document);
            codiceFiscale.setTextContent(config.getBillingCodiceFiscale());
            datiAnagrafici.appendChild(codiceFiscale);
        }

        // Create the Anagrafica element
        Element anagrafica = createFPAElement("fpa:Anagrafica", document);
        datiAnagrafici.appendChild(anagrafica);

        // The schema treats a business name and a person's first/last names as alternatives.
        if (isNotBlank(config.getBillingAnagraficaDenominazione())) {
            anagrafica.appendChild(createFPAElement("fpa:Denominazione", document,
                    config.getBillingAnagraficaDenominazione()));
        } else {
            anagrafica.appendChild(createFPAElement("fpa:Nome", document, config.getBillingAnagraficaNome()));
            anagrafica.appendChild(createFPAElement("fpa:Cognome", document, config.getBillingAnagraficaCognome()));
        }
        if (isNotBlank(config.getBillingAnagraficaTitolo())) {
            // Create the Titolo element and set its text content
            Element titolo = createFPAElement("fpa:Titolo", document);
            titolo.setTextContent(config.getBillingAnagraficaTitolo());
            anagrafica.appendChild(titolo);
        }
        if (isNotBlank(config.getBillingAnagraficaCodiceEORI())) {
            // Create the CodEORI element and set its text content
            Element codiceEORI = createFPAElement("fpa:CodEORI", document);
            codiceEORI.setTextContent(config.getBillingAnagraficaCodiceEORI());
            anagrafica.appendChild(codiceEORI);
        }
        // Create the Sede element
        Element sede = createFPAElement("fpa:Sede", document);
        cessionarioCommittenteExtension.appendChild(sede);
        // Create the Indirizzo element and set its text content
        Element indirizzo = createFPAElement("fpa:Indirizzo", document, config.getBillingSedeIndirizzo());
        sede.appendChild(indirizzo);

        if (isNotBlank(config.getBillingSedeNumeroCivico())) {
            // Create the NumeroCivico element and set its text content
            Element numeroCivico = createFPAElement("fpa:NumeroCivico", document);
            numeroCivico.setTextContent(config.getBillingSedeNumeroCivico());
            sede.appendChild(numeroCivico);
        }
        // Create the CAP element and set its text content
        Element cap = createFPAElement("fpa:CAP", document, config.getBillingSedeCap());
        // Create the Comune element and set its text content
        Element comune = createFPAElement("fpa:Comune", document, config.getBillingSedeComune());
        sede.appendChild(cap);
        sede.appendChild(comune);
        if (isNotBlank(config.getBillingSedeProvincia())) {
            // Create the Provincia element and set its text content
            Element provincia = createFPAElement("fpa:Provincia", document, config.getBillingSedeProvincia());
            sede.appendChild(provincia);
        }
        // Create the Nazione element and set its text content
        Element nazione = createFPAElement("fpa:Nazione", document, config.getBillingSedeNazione());
        sede.appendChild(nazione);

        billingContactPerson.getExtensions().addExtension(cessionarioCommittenteExtension);

    }

    /**
     * <p>
     * Java class for TerzoIntermediarioSoggettoEmittente extension.
     *
     * <p>
     * The following schema fragment shows an example content of this section:
     * 
     * 
     * <pre>
     * &lt;md:Extensions xmlns:fpa="https://spid.gov.it/invoicing-extensions">
     *   &lt;fpa:TerzoIntermediarioSoggettoEmittente>
     *         terzo_intermediario_soggetto_emittente
     *   &lt;/fpa:TerzoIntermediarioSoggettoEmittente>
     * &lt;/md:Extensions>
     * </pre>
     * 
     * @param billingContactPerson Billing XML Element
     * @param config               IDPConfiguration
     * @throws ConfigurationException when there are issues with the configuration
     */
    public void addTerzoIntermediarioSoggettoEmittente(ContactType billingContactPerson,
            SpidIdentityProviderConfig config) throws ConfigurationException {

        String billingTerzoIntermediarioSoggettoEmittente = config.getBillingTerzoIntermediarioSoggettoEmittente();
        if (isBlank(billingTerzoIntermediarioSoggettoEmittente)) {
            return;
        }
        // Extensions
        if (billingContactPerson.getExtensions() == null) {
            billingContactPerson.setExtensions(new ExtensionsType());
        }

        Document document = DocumentUtil.createDocument();

        // Create the TerzoIntermediarioSoggettoEmittente and set its text content
        Element terzoIntermediarioSoggettoEmittente =  createFPAElement("fpa:TerzoIntermediarioSoggettoEmittente", document, billingTerzoIntermediarioSoggettoEmittente);

        billingContactPerson.getExtensions().addExtension(terzoIntermediarioSoggettoEmittente);
    }

    /*
     *  Some macro
     */

    private static boolean isNotBlank(String string) {
        return !isBlank(string);
    }

    private static boolean isBlank(String string) {
        return string == null || string.trim().isEmpty();
    }

    private Element createFPAElement(String qualifiedName, Document document) {
        Element element = document.createElementNS(FPA_METADATA_EXTENSIONS_NS,
                qualifiedName);
        element.setAttributeNS(XMLNS_NS, FPA_QUALIFIED_NAME, FPA_METADATA_EXTENSIONS_NS);
        return element;
    }

    private Element createFPAElement(String qualifiedName, Document document, String value) {
        Element element = createFPAElement(qualifiedName, document);
        element.setTextContent(value);
        return element;
    }
}
