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
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import java.util.stream.Stream;
import javax.xml.parsers.ParserConfigurationException;

import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;

import org.jboss.logging.Logger;
import org.keycloak.broker.provider.IdentityProviderMapper;
import org.keycloak.broker.spid.SpidIdentityProviderConfig;
import org.keycloak.common.util.PemUtils;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.dom.saml.v2.metadata.EndpointType;
import org.keycloak.dom.saml.v2.metadata.EntityDescriptorType;
import org.keycloak.dom.saml.v2.metadata.IndexedEndpointType;
import org.keycloak.dom.saml.v2.metadata.KeyDescriptorType;
import org.keycloak.dom.saml.v2.metadata.KeyTypes;
import org.keycloak.dom.saml.v2.metadata.SPSSODescriptorType;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.saml.SAMLEncryptionAlgorithms;
import org.keycloak.protocol.saml.SamlService;
import org.keycloak.protocol.saml.mappers.SamlMetadataDescriptorUpdater;
import org.keycloak.saml.SPMetadataDescriptor;
import org.keycloak.saml.SignatureAlgorithm;
import org.keycloak.saml.common.constants.JBossSAMLURIConstants;
import org.keycloak.saml.common.exceptions.ConfigurationException;
import org.keycloak.saml.common.exceptions.ParsingException;
import org.keycloak.saml.common.exceptions.ProcessingException;
import org.keycloak.saml.processing.core.saml.v2.util.SAMLMetadataUtil;
import org.keycloak.services.Urls;
import org.keycloak.utils.StringUtil;
import org.w3c.dom.Element;

/** Builds both the broker's per-alias descriptor and the realm's federated SPID descriptor. */
public final class SpidMetadataExporter {
    private static final Logger LOG = Logger.getLogger(SpidMetadataExporter.class);
    private final List<SpidIdentityProviderConfig> providers;
    private final List<SpidIdentityProviderConfig> encryptedProviders;
    private final SpidIdentityProviderConfig config;
    private final boolean aggregate;

    SpidMetadataExporter(List<SpidIdentityProviderConfig> providers, boolean aggregate) {
        this.providers = providers;
        this.encryptedProviders = providers.stream().filter(SpidIdentityProviderConfig::isWantAssertionsEncrypted).toList();
        this.config = providers.get(0);
        this.aggregate = aggregate;
    }

    public static Response export(KeycloakSession session, UriInfo uriInfo, RealmModel realm,
                                  SpidIdentityProviderConfig config) {
        return new SpidMetadataExporter(List.of(config), false).response(session, uriInfo, realm);
    }

    static Response exportRealm(KeycloakSession session, List<SpidIdentityProviderConfig> providers) {
        return new SpidMetadataExporter(providers, true)
                .response(session, session.getContext().getUri(), session.getContext().getRealm());
    }

    private Response response(KeycloakSession session, UriInfo uriInfo, RealmModel realm) {
        URI baseUri = uriInfo.getBaseUri();
        String realmName = realm.getName();
        try {
            EntityDescriptorType descriptor = buildDescriptor(
                    alias -> Urls.identityProviderAuthnResponse(baseUri, alias, realmName),
                    Urls.realmIssuer(baseUri, realmName), realm.getDefaultLocale(),
                    signingKeys(session, realm), encryptionKeys(session, realm));
            try (Stream<IdentityProviderMapperModel> mappers = session.identityProviders()
                    .getMappersByAliasStream(config.getAlias())) {
                mappers.forEach(mapper -> {
                    var factory = session.getKeycloakSessionFactory()
                            .getProviderFactory(IdentityProviderMapper.class, mapper.getIdentityProviderMapper());
                    if (factory instanceof SamlMetadataDescriptorUpdater updater) {
                        updater.updateMetadata(mapper, descriptor);
                    }
                });
            }

            // Mappers can be added after the provider is saved. Check their combined output at export.
            validateAttributeServices(SAMLMetadataUtil.locateSPSSODescriptorType(descriptor), config.getAlias());

            // Sign only the final descriptor, including all SPID extensions and requested attributes.
            String xml = config.isSignSpMetadata()
                    ? sign(descriptor, session.keys().getActiveKey(realm, KeyUse.SIG, Algorithm.RS256))
                    : SAMLMetadataUtil.writeEntityDescriptorType(descriptor);
            return Response.ok(xml, MediaType.APPLICATION_XML_TYPE).build();
        } catch (InvalidProviderException e) {
            return e.response();
        } catch (MissingEncryptionKeyException e) {
            return Response.serverError().type(MediaType.TEXT_PLAIN_TYPE).entity(e.getMessage()).build();
        } catch (ConfigurationException | ParsingException | ProcessingException e) {
            throw new IllegalStateException("Cannot export SPID metadata", e);
        }
    }

    static void validateAttributeServices(SPSSODescriptorType sp, String alias) {
        var services = sp.getAttributeConsumingService();
        if (services.isEmpty()) {
            LOG.warnf("Missing AttributeConsumingService for SPID alias '%s'", alias);
            throw new InvalidProviderException();
        }
        for (var service : services) {
            if (service.getServiceName().stream().noneMatch(name ->
                    StringUtil.isNotBlank(name.getLang()) && StringUtil.isNotBlank(name.getValue()))) {
                LOG.warnf("Missing ServiceName for SPID alias '%s'", alias);
                throw new InvalidProviderException();
            }
            var attributes = service.getRequestedAttribute();
            if (attributes.isEmpty() || attributes.stream().anyMatch(a -> StringUtil.isBlank(a.getName()))) {
                LOG.warnf("Missing RequestedAttribute or its Name for SPID alias '%s'", alias);
                throw new InvalidProviderException();
            }
        }
    }

    EntityDescriptorType buildDescriptor(Function<String, URI> endpointForAlias, String realmIssuer, String locale,
                                         List<KeyDescriptorType> signingKeys, List<KeyDescriptorType> encryptionKeys)
            throws ConfigurationException {
        List<EndpointType> assertionConsumers = new ArrayList<>();
        List<EndpointType> logoutServices = new ArrayList<>();
        for (SpidIdentityProviderConfig provider : providers) {
            URI endpoint = endpointForAlias.apply(provider.getAlias());
            assertionConsumers.add(new EndpointType(binding(provider.isPostBindingResponse()), endpoint));
            logoutServices.add(new EndpointType(binding(provider.isPostBindingLogout()), endpoint));
        }

        EntityDescriptorType descriptor = SPMetadataDescriptor.buildSPDescriptor(
                assertionConsumers, logoutServices,
                config.isWantAuthnRequestsSigned(), config.isWantAssertionsSigned(), !encryptedProviders.isEmpty(),
                effectiveEntityId(config, realmIssuer), config.getNameIDPolicyFormat(),
                signingKeys, encryptionKeys, config.getDescriptorCacheSeconds());
        SPSSODescriptorType sp = SAMLMetadataUtil.locateSPSSODescriptorType(descriptor);
        SpidSPMetadataResourceHelper helper = new SpidSPMetadataResourceHelper();
        helper.addAttributeService(sp, config, locale == null ? "en" : locale);
        if (aggregate) {
            // The federated endpoint historically starts at 0, even for one IdP. The broker starts at 1.
            List<IndexedEndpointType> endpoints = sp.getAssertionConsumerService();
            for (int i = 0; i < endpoints.size(); i++) {
                endpoints.get(i).setIndex(i);
            }
            helper.addOrganizationAndContacts(descriptor, config);
        }
        return descriptor;
    }

    // Match the Issuer used by SAMLIdentityProvider for the alias's AuthnRequest.
    static String effectiveEntityId(SpidIdentityProviderConfig provider, String realmIssuer) {
        String entityId = provider.getEntityId();
        return entityId == null || entityId.isEmpty() ? realmIssuer : entityId;
    }

    private static URI binding(boolean post) {
        return (post ? JBossSAMLURIConstants.SAML_HTTP_POST_BINDING
                : JBossSAMLURIConstants.SAML_HTTP_REDIRECT_BINDING).getUri();
    }

    private static List<KeyDescriptorType> signingKeys(KeycloakSession session, RealmModel realm) {
        // Keep passive signing certificates available during key rotation.
        try (Stream<KeyWrapper> keys = session.keys().getKeysStream(realm, KeyUse.SIG, Algorithm.RS256)) {
            return keys.filter(key -> key.getCertificate() != null)
                    .sorted(SamlService::compareKeys)
                    .map(key -> SPMetadataDescriptor.buildKeyDescriptorType(keyInfo(key), KeyTypes.SIGNING))
                    .toList();
        }
    }

    private List<KeyDescriptorType> encryptionKeys(KeycloakSession session, RealmModel realm) {
        if (encryptedProviders.isEmpty()) {
            return List.of();
        }
        try (Stream<KeyWrapper> keys = session.keys().getKeysStream(realm)) {
            var usable = keys.filter(key -> key.getCertificate() != null && key.getPrivateKey() instanceof PrivateKey);
            return selectEncryptionKeys(usable).stream()
                    .map(key -> SPMetadataDescriptor.buildKeyDescriptorType(keyInfo(key), KeyTypes.ENCRYPTION,
                            SAMLEncryptionAlgorithms.forKeycloakIdentifier(key.getAlgorithmOrDefault()).getXmlEncIdentifiers()))
                    .toList();
        }
    }

    // The SP has one set of KeyDescriptors. Publish the union once, but check coverage for every IdP.
    List<KeyWrapper> selectEncryptionKeys(Stream<KeyWrapper> usable) {
        List<KeyWrapper> selected = usable
                .filter(key -> KeyUse.ENC.equals(key.getUse()) && key.getStatus().isActive())
                .filter(key -> SAMLEncryptionAlgorithms.forKeycloakIdentifier(key.getAlgorithmOrDefault()) != null)
                .filter(key -> encryptedProviders.stream().anyMatch(provider -> accepts(provider, key)))
                .sorted(SamlService::compareKeys)
                .toList();
        for (var provider : encryptedProviders) {
            if (selected.stream().noneMatch(key -> accepts(provider, key))) {
                throw new MissingEncryptionKeyException();
            }
        }
        return selected;
    }

    private static boolean accepts(SpidIdentityProviderConfig provider, KeyWrapper key) {
        // Match SAMLDecryptionKeysLocator, including an unspecified algorithm.
        String algorithm = provider.getEncryptionAlgorithm();
        return algorithm == null || algorithm.isBlank() || algorithm.equals(key.getAlgorithmOrDefault());
    }

    static final class InvalidProviderException extends IllegalStateException {
        InvalidProviderException() {
            super("Invalid SPID configuration");
        }

        Response response() {
            return Response.status(Response.Status.SERVICE_UNAVAILABLE)
                    .type(MediaType.TEXT_PLAIN_TYPE).entity(getMessage()).build();
        }
    }

    private static final class MissingEncryptionKeyException extends IllegalStateException {
        MissingEncryptionKeyException() {
            super("No active SPID encryption key and certificate for a required algorithm.");
        }
    }

    private static Element keyInfo(KeyWrapper key) {
        try {
            return SPMetadataDescriptor.buildKeyInfoElement(key.getKid(), PemUtils.encodeCertificate(key.getCertificate()));
        } catch (ParserConfigurationException e) {
            throw new IllegalStateException("Cannot build SPID metadata KeyInfo", e);
        }
    }

    private String sign(EntityDescriptorType descriptor, KeyWrapper key)
            throws ConfigurationException, ParsingException, ProcessingException {
        X509Certificate certificate = key.getCertificate();
        String name = config.getXmlSigKeyInfoKeyNameTransformer().getKeyName(key.getKid(), certificate);
        KeyPair pair = new KeyPair(certificate.getPublicKey(), (PrivateKey) key.getPrivateKey());
        SignatureAlgorithm algorithm = config.getSignatureAlgorithm() == null
                ? SignatureAlgorithm.RSA_SHA256 : SignatureAlgorithm.valueOf(config.getSignatureAlgorithm());
        return SAMLMetadataUtil.signEntityDescriptorType(descriptor, algorithm, name, certificate, pair);
    }
}
