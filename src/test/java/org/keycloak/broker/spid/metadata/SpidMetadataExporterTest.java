/*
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

package org.keycloak.broker.spid.metadata;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.Test;
import org.keycloak.broker.spid.SpidIdentityProviderConfig;
import org.keycloak.broker.spid.SpidIdentityProviderFactory;
import org.keycloak.broker.spid.mappers.SpidUserAttributeMapper;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.KeyStatus;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.dom.saml.v2.metadata.EntityDescriptorType;
import org.keycloak.dom.saml.v2.metadata.KeyTypes;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.protocol.saml.SamlPrincipalType;
import org.keycloak.saml.SPMetadataDescriptor;
import org.keycloak.saml.common.util.DocumentUtil;
import org.keycloak.saml.processing.core.saml.v2.util.SAMLMetadataUtil;
import org.w3c.dom.Document;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.keycloak.saml.common.constants.JBossSAMLURIConstants.NAMEID_FORMAT_TRANSIENT;
import static org.keycloak.saml.common.constants.JBossSAMLURIConstants.SAML_HTTP_POST_BINDING;
import static org.keycloak.saml.common.constants.JBossSAMLURIConstants.SAML_HTTP_REDIRECT_BINDING;

public class SpidMetadataExporterTest {
    private static final String REALM = "https://sp.example.org/auth/realms/example";
    private static final String SPID = "https://spid.gov.it/saml-extensions";
    private static final String FPA = "https://spid.gov.it/invoicing-extensions";

    @Test
    public void rejectTheWholeDescriptorWhenAMigratedAliasCannotLogin() {
        var first = provider("a");
        var legacy = provider("b");
        for (String key : List.of("wantAssertionsSigned", "signSpMetadata", "postBindingResponse",
                "forceAuthn", "principalType", "principalAttribute", "nameIDPolicyFormat", "singleSignOnServiceUrl")) {
            var original = legacy.getConfig().remove(key);
            assertThrows(key, IllegalStateException.class, () ->
                    SpidSpMetadataResourceProvider.enabledProviders(Stream.of(first, legacy), REALM));
            legacy.getConfig().put(key, original);
        }
        legacy.getConfig().put("authnContextComparisonType", "better");
        assertThrows(IllegalStateException.class, () ->
                SpidSpMetadataResourceProvider.enabledProviders(Stream.of(first, legacy), REALM));
        legacy.setEnabled(false);
        assertEquals(1, SpidSpMetadataResourceProvider.enabledProviders(Stream.of(first, legacy), REALM).size());
    }

    @Test
    public void federatedMetadataRequiresMatchingEffectiveEntityIds() throws Exception {
        var first = provider("a");
        var second = provider("b");
        first.setEntityId(REALM);
        // An omitted or empty field inherits the public realm issuer, including the base path.
        var providers = SpidSpMetadataResourceProvider.enabledProviders(Stream.of(first, second), REALM);
        assertEquals(REALM, build(providers, true).getEntityID());
        second.setEntityId("");
        providers = SpidSpMetadataResourceProvider.enabledProviders(Stream.of(second, first), REALM);
        assertEquals(REALM, build(providers, true).getEntityID());

        first.setEntityId("https://sp.example.org/custom");
        var error = assertThrows(IllegalStateException.class, () ->
                SpidSpMetadataResourceProvider.enabledProviders(Stream.of(first, second), REALM));
        assertEquals("Invalid SPID configuration", error.getMessage());
        second.setEntityId("https://sp.example.org/other");
        assertThrows(IllegalStateException.class, () ->
                SpidSpMetadataResourceProvider.enabledProviders(Stream.of(second, first), REALM));
        assertEquals(second.getEntityId(), build(List.of(second), false).getEntityID());
        second.setEnabled(false);
        providers = SpidSpMetadataResourceProvider.enabledProviders(Stream.of(first, second), REALM);
        assertEquals(first.getEntityId(), build(providers, true).getEntityID());
    }

    @Test
    public void federatedMetadataRequiresMatchingEffectiveServiceIndexes() throws Exception {
        var first = provider("a");
        var second = provider("b");
        first.setAttributeConsumingServiceIndex(7);
        // The second alias has no configured index, so its request would explicitly use 1.
        assertThrows(IllegalStateException.class, () ->
                SpidSpMetadataResourceProvider.enabledProviders(Stream.of(second, first), REALM));
        first.setAttributeConsumingServiceIndex(1);
        assertEquals(2, SpidSpMetadataResourceProvider.enabledProviders(Stream.of(first, second), REALM).size());
        second.setAttributeConsumingServiceIndex(7);
        assertThrows(IllegalStateException.class, () ->
                SpidSpMetadataResourceProvider.enabledProviders(Stream.of(first, second), REALM));
        second.setEnabled(false);
        assertEquals(1, SpidSpMetadataResourceProvider.enabledProviders(Stream.of(first, second), REALM).size());
        second.setEnabled(true);
        for (int index : List.of(0, 7, 65535)) {
            first.setAttributeConsumingServiceIndex(index);
            second.setAttributeConsumingServiceIndex(index);
            var providers = SpidSpMetadataResourceProvider.enabledProviders(Stream.of(first, second), REALM);
            var sp = SAMLMetadataUtil.locateSPSSODescriptorType(build(providers, true));
            assertEquals(1, sp.getAttributeConsumingService().size());
            assertEquals(index, sp.getAttributeConsumingService().getFirst().getIndex());
        }
    }

    @Test
    public void realmUsesFirstEnabledSpidAliasAndPerProviderBindings() throws Exception {
        var first = provider("b");
        first.setProviderId("spid");
        first.setEntityId("https://sp.example.org");
        first.setPostBindingAuthnRequest(false);
        first.setPostBindingLogout(false);
        first.setAttributeConsumingServiceIndex(7);
        first.setAttributeConsumingServiceName("it|Comune, en|Town hall");
        var second = provider("z");
        second.setEntityId(first.getEntityId());
        second.setAttributeConsumingServiceIndex(7);
        second.setPostBindingLogout(true);
        var disabled = provider("a");
        disabled.setEnabled(false);
        var saml = provider("aa");
        saml.setProviderId("saml");

        Stream<IdentityProviderModel> models = Stream.of(second, disabled, saml, first);
        var providers = SpidSpMetadataResourceProvider.enabledProviders(models, REALM);
        var descriptor = build(providers, true);
        assertEquals(first.getEntityId(), descriptor.getEntityID());
        var sp = SAMLMetadataUtil.locateSPSSODescriptorType(descriptor);
        var acs = sp.getAssertionConsumerService();
        var slo = sp.getSingleLogoutService();
        assertEquals(2, acs.size());
        assertEquals(2, slo.size());
        assertEquals(0, acs.get(0).getIndex());
        assertEquals(1, acs.get(1).getIndex());
        assertTrue(acs.get(0).isIsDefault());
        assertNull(acs.get(1).isIsDefault());
        assertEquals(endpoint("b"), acs.get(0).getLocation());
        assertEquals(endpoint("z"), slo.get(1).getLocation());
        assertEquals(SAML_HTTP_POST_BINDING.getUri(), acs.get(0).getBinding());
        assertEquals(SAML_HTTP_REDIRECT_BINDING.getUri(), slo.get(0).getBinding());
        assertEquals(SAML_HTTP_POST_BINDING.getUri(), acs.get(1).getBinding());
        assertEquals(SAML_HTTP_POST_BINDING.getUri(), slo.get(1).getBinding());

        var service = sp.getAttributeConsumingService().get(0);
        assertEquals(7, service.getIndex());
        assertEquals("Comune", service.getServiceName().get(0).getValue());
        assertEquals("en", service.getServiceName().get(1).getLang());
        assertEquals("Town hall", service.getServiceName().get(1).getValue());
    }

    @Test
    public void singleProviderKeepsDistinctIndicesAndPlainServiceName() throws Exception {
        var config = provider("example");
        config.setAttributeConsumingServiceName("Servizio");
        for (boolean aggregate : List.of(true, false)) {
            var descriptor = build(List.of(config), aggregate);
            assertEquals(REALM, descriptor.getEntityID());
            var sp = SAMLMetadataUtil.locateSPSSODescriptorType(descriptor);
            assertEquals(aggregate ? 0 : 1, sp.getAssertionConsumerService().get(0).getIndex());
            var service = sp.getAttributeConsumingService().get(0);
            assertEquals(1, service.getIndex());
            assertEquals("it", service.getServiceName().get(0).getLang());
            assertEquals("Servizio", service.getServiceName().get(0).getValue());
        }
    }

    @Test
    public void namedAttributeCannotReplaceAMissingServiceName() throws Exception {
        var config = provider("example");
        for (String names : List.of("", "it|  , |Town hall")) {
            config.setAttributeConsumingServiceName(names);
            var descriptor = build(List.of(config), true);
            addAttribute(descriptor, Map.of("attribute.name", "fiscalNumber"));
            var sp = SAMLMetadataUtil.locateSPSSODescriptorType(descriptor);
            var error = assertThrows(SpidMetadataExporter.InvalidProviderException.class,
                    () -> SpidMetadataExporter.validateAttributeServices(sp, config.getAlias()));
            assertEquals("Invalid SPID configuration", error.getMessage());
        }
    }

    @Test
    public void bothDescriptorsRequireNamedAttributesAfterMapperUpdates() throws Exception {
        var config = provider("example");
        config.setAttributeConsumingServiceName("it|Comune");
        for (boolean aggregate : List.of(true, false)) {
            var descriptor = build(List.of(config), aggregate);
            var sp = SAMLMetadataUtil.locateSPSSODescriptorType(descriptor);
            assertThrows(SpidMetadataExporter.InvalidProviderException.class,
                    () -> SpidMetadataExporter.validateAttributeServices(sp, config.getAlias()));
            addAttribute(descriptor, Map.of("attribute.name", "fiscalNumber"));
            SpidMetadataExporter.validateAttributeServices(sp, config.getAlias());

            // A valid attribute cannot make up for another mapper missing Name.
            var settings = aggregate ? Map.of("attribute.friendly.name", "name")
                    : Map.of("attribute.name", "  ", "attribute.friendly.name", "name");
            addAttribute(descriptor, settings);
            assertThrows(SpidMetadataExporter.InvalidProviderException.class,
                    () -> SpidMetadataExporter.validateAttributeServices(sp, config.getAlias()));
        }
    }

    private static void addAttribute(EntityDescriptorType descriptor, Map<String, String> settings) {
        var mapper = new IdentityProviderMapperModel();
        mapper.setConfig(settings);
        new SpidUserAttributeMapper().updateMetadata(mapper, descriptor);
    }

    @Test
    public void mixedProvidersPublishTheEncryptionKeyRegardlessOfAliasOrder() throws Exception {
        var plain = provider("plain");
        var encrypted = provider("encrypted");
        encrypted.setWantAssertionsEncrypted(true);
        var key = encryptionKey(Algorithm.RSA_OAEP);
        var descriptorKey = SPMetadataDescriptor.buildKeyDescriptorType(
                SPMetadataDescriptor.buildKeyInfoElement("key", "Y2VydA=="), KeyTypes.ENCRYPTION);
        for (var order : List.of(List.of(plain, encrypted), List.of(encrypted, plain))) {
            var exporter = new SpidMetadataExporter(order, true);
            assertEquals(List.of(key), exporter.selectEncryptionKeys(Stream.of(key)));
            var descriptor = exporter.buildDescriptor(SpidMetadataExporterTest::endpoint, REALM, "it",
                    List.of(), List.of(descriptorKey));
            assertEquals(List.of(descriptorKey), SAMLMetadataUtil.locateSPSSODescriptorType(descriptor).getKeyDescriptor());
        }
        var single = new SpidMetadataExporter(List.of(plain), false);
        assertTrue(single.selectEncryptionKeys(Stream.of(key)).isEmpty());
    }

    @Test
    public void encryptionKeysCoverEachRequestedAlgorithmOnceAndFollowRealmPriority() {
        var oaep = provider("oaep");
        oaep.setWantAssertionsEncrypted(true);
        oaep.setEncryptionAlgorithm(Algorithm.RSA_OAEP);
        var legacy = provider("legacy");
        legacy.setWantAssertionsEncrypted(true);
        legacy.setEncryptionAlgorithm(Algorithm.RSA1_5);
        var any = provider("any");
        any.setWantAssertionsEncrypted(true);
        any.setEncryptionAlgorithm(" ");

        var primary = encryptionKey(Algorithm.RSA_OAEP);
        primary.setProviderPriority(100);
        var secondary = encryptionKey(Algorithm.RSA1_5);
        for (var providers : List.of(List.of(legacy, oaep), List.of(oaep, legacy), List.of(legacy, oaep, any))) {
            var both = new SpidMetadataExporter(providers, true);
            assertEquals(List.of(primary, secondary), both.selectEncryptionKeys(Stream.of(secondary, primary)));
        }
        var single = new SpidMetadataExporter(List.of(oaep), false);
        assertEquals(List.of(primary), single.selectEncryptionKeys(Stream.of(secondary, primary)));
    }

    @Test
    public void missingAlgorithmRejectsTheWholeExportWithoutDisclosingConfiguration() {
        var any = provider("any");
        any.setWantAssertionsEncrypted(true);
        var required = provider("private-alias");
        required.setWantAssertionsEncrypted(true);
        required.setEncryptionAlgorithm(Algorithm.RSA_OAEP);
        var exporter = new SpidMetadataExporter(List.of(any, required), true);
        var passive = encryptionKey(Algorithm.RSA_OAEP);
        passive.setStatus(KeyStatus.PASSIVE);
        var signing = encryptionKey(Algorithm.RSA_OAEP);
        signing.setUse(KeyUse.SIG);
        var error = assertThrows(IllegalStateException.class, () -> exporter.selectEncryptionKeys(
                Stream.of(encryptionKey(Algorithm.RSA1_5), passive, signing)));
        assertEquals("No active SPID encryption key and certificate for a required algorithm.", error.getMessage());

        var single = new SpidMetadataExporter(List.of(any), false);
        assertThrows(IllegalStateException.class, () -> single.selectEncryptionKeys(Stream.empty()));
        assertThrows(IllegalStateException.class, () -> single.selectEncryptionKeys(Stream.of(encryptionKey("unsupported"))));
    }

    private static KeyWrapper encryptionKey(String algorithm) {
        var key = new KeyWrapper();
        key.setAlgorithm(algorithm);
        key.setUse(KeyUse.ENC);
        key.setStatus(KeyStatus.ACTIVE);
        return key;
    }

    @Test
    public void publicExtensionsOnlyAppearInTheFederatedDocument() throws Exception {
        var config = provider("public");
        config.setIpaCode("comune");
        var xml = document(config, true);
        assertEquals(1, xml.getElementsByTagNameNS(SPID, "Public").getLength());
        assertEquals("comune", xml.getElementsByTagNameNS(SPID, "IPACode").item(0).getTextContent());
        assertEquals(0, xml.getElementsByTagNameNS(SPID, "Private").getLength());
        assertEquals(0, document(config, false).getElementsByTagNameNS(SPID, "Public").getLength());
    }

    @Test
    public void privateExtensionsAndBillingSurviveSerialization() throws Exception {
        var config = provider("private");
        config.setSpPrivate(true);
        config.setVatNumber("IT00000000000");
        config.setFiscalCode("00000000000");
        config.setBillingContactEmail("billing@example.org");
        config.setBillingIdPaese("IT");
        config.setBillingIdCodice("00000000000");
        config.setBillingAnagraficaDenominazione("Example");
        config.setBillingTerzoIntermediarioSoggettoEmittente("Intermediario");
        var xml = document(config, true);
        assertEquals(1, xml.getElementsByTagNameNS(SPID, "Private").getLength());
        assertEquals(0, xml.getElementsByTagNameNS(SPID, "Public").getLength());
        assertEquals(config.getVatNumber(), xml.getElementsByTagNameNS(SPID, "VATNumber").item(0).getTextContent());
        assertEquals(config.getFiscalCode(), xml.getElementsByTagNameNS(SPID, "FiscalCode").item(0).getTextContent());
        assertEquals(1, xml.getElementsByTagNameNS(FPA, "CessionarioCommittente").getLength());
        assertEquals("Intermediario",
                xml.getElementsByTagNameNS(FPA, "TerzoIntermediarioSoggettoEmittente").item(0).getTextContent());
    }

    private static SpidIdentityProviderConfig provider(String alias) {
        var config = new SpidIdentityProviderConfig();
        config.setAlias(alias);
        config.setProviderId(SpidIdentityProviderFactory.PROVIDER_ID);
        config.setEnabled(true);
        config.setIdpEntityId("https://" + alias + ".example.org");
        config.setSingleSignOnServiceUrl("https://" + alias + ".example.org/login");
        config.setValidateSignature(true);
        config.setWantAssertionsSigned(true);
        config.setWantAuthnRequestsSigned(true);
        config.setSignSpMetadata(true);
        config.setPostBindingResponse(true);
        config.setForceAuthn(true);
        config.setPrincipalType(SamlPrincipalType.ATTRIBUTE);
        config.setPrincipalAttribute("fiscalNumber");
        config.addSigningCertificate("Y2VydA==");
        config.setAuthnContextClassRefs("[\"https://www.spid.gov.it/SpidL2\"]");
        config.setNameIDPolicyFormat(NAMEID_FORMAT_TRANSIENT.get());
        config.setOtherContactEmail("technical@example.org");
        config.setOrganizationNames("it|Comune");
        config.setOrganizationDisplayNames("it|Comune, en|Town hall");
        config.setOrganizationUrls("it|https://sp.example.org");
        return config;
    }

    private static URI endpoint(String alias) {
        return URI.create(REALM + "/broker/" + alias + "/endpoint");
    }

    private static EntityDescriptorType build(List<SpidIdentityProviderConfig> providers, boolean aggregate)
            throws Exception {
        return new SpidMetadataExporter(providers, aggregate)
                .buildDescriptor(SpidMetadataExporterTest::endpoint, REALM, "it", List.of(), List.of());
    }

    private static Document document(SpidIdentityProviderConfig config, boolean aggregate) throws Exception {
        return DocumentUtil.getDocument(SAMLMetadataUtil.writeEntityDescriptorType(build(List.of(config), aggregate)));
    }
}
