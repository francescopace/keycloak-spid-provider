package org.keycloak.broker.spid;

import static org.junit.Assert.*;

import java.lang.reflect.Proxy;
import java.util.List;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.junit.Test;
import org.keycloak.broker.provider.IdentityBrokerException;
import org.keycloak.common.enums.SslRequired;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.saml.SamlPrincipalType;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.saml.SAML2AuthnRequestBuilder;
import org.keycloak.saml.SignatureAlgorithm;
import org.keycloak.saml.common.constants.JBossSAMLURIConstants;

public class SpidIdentityProviderFactoryTest {
    private static final String METADATA = """
            <EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.org">
              <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAuthnRequestsSigned="false">
                <KeyDescriptor use="signing">
                  <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
                    <ds:X509Data><ds:X509Certificate>Y2VydA==</ds:X509Certificate></ds:X509Data>
                  </ds:KeyInfo>
                </KeyDescriptor>
                <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/logout"/>
                <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/login"/>
              </IDPSSODescriptor>
            </EntityDescriptor>
            """;

    private final SpidIdentityProviderFactory factory = new SpidIdentityProviderFactory();
    private final RealmModel realm = (RealmModel) Proxy.newProxyInstance(getClass().getClassLoader(),
            new Class<?>[]{RealmModel.class}, (proxy, method, args) -> {
                if ("getSslRequired".equals(method.getName())) {
                    return SslRequired.ALL;
                }
                throw new UnsupportedOperationException(method.getName());
            });

    private SpidIdentityProviderConfig imported() {
        var config = factory.createConfig();
        config.setConfig(factory.parseConfig(null, METADATA));
        config.setEnabled(true);
        return config;
    }

    @Test
    public void importsMixedBindingsAndRequiresSignedExchanges() {
        var config = imported();
        assertEquals("https://idp.example.org", config.getIdpEntityId());
        assertEquals("https://idp.example.org/login", config.getSingleSignOnServiceUrl());
        assertEquals("https://idp.example.org/logout", config.getSingleLogoutServiceUrl());
        assertTrue(config.isForceAuthn());
        assertTrue(config.isPostBindingAuthnRequest());
        assertTrue(config.isPostBindingResponse());
        assertFalse(config.isArtifactBindingResponse());
        assertFalse(config.isPostBindingLogout());
        assertTrue(config.isValidateSignature());
        assertTrue(config.isSignSpMetadata());
        assertTrue(config.isWantAssertionsSigned());
        assertTrue(config.isWantAuthnRequestsSigned());
        assertArrayEquals(new String[]{"Y2VydA=="}, config.getSigningCertificates());
        assertEquals(JBossSAMLURIConstants.NAMEID_FORMAT_TRANSIENT.get(), config.getNameIDPolicyFormat());
        assertEquals(SamlPrincipalType.ATTRIBUTE, config.getPrincipalType());
        assertEquals("fiscalNumber", config.getPrincipalAttribute());
    }

    @Test
    public void enforcesPolicyWhenSavingAndLoadingExistingProviders() {
        imported().validate(realm);
        for (String key : List.of("validateSignature", "wantAssertionsSigned", "wantAuthnRequestsSigned",
                "signingCertificate", "signSpMetadata", "postBindingResponse", "forceAuthn")) {
            var config = imported();
            config.getConfig().put(key, "signingCertificate".equals(key) ? " " : "false");
            assertInvalidExceptLocalLogout(config);
            config.getConfig().remove(key);
            assertInvalidExceptLocalLogout(config);
        }
        var artifact = imported();
        artifact.setArtifactBindingResponse(true);
        assertInvalidExceptLocalLogout(artifact);
    }

    @Test
    public void rejectsBlankEntriesInTheNativeSigningCertificateList() {
        var config = imported();
        for (String valid : List.of("Y2VydA==", " Y2VydA== ", "Y2VydA==,", "Y2VydA==, bmV4dA==")) {
            config.getConfig().put("signingCertificate", valid);
            config.validate(realm);
            assertTrue(config.checkSpidConfiguration());
            assertEquals(valid, config.getConfig().get("signingCertificate"));
        }
        for (String invalid : List.of(",", ", Y2VydA==,", "Y2VydA==,,bmV4dA==", "Y2VydA==,  ,bmV4dA==", "Y2VydA==, ")) {
            config.getConfig().put("signingCertificate", invalid);
            assertInvalidExceptLocalLogout(config);
        }
        config.setEnabled(false);
        config.validate(realm);
    }

    @Test
    public void rejectsWhitespaceOnlySpIdsAndKeepsTheRealmIssuerFallback() {
        var config = imported();
        config.getConfig().remove("entityId");
        config.validate(realm);
        assertNull(config.getEntityId());
        for (String valid : List.of("", "https://sp.example.org")) {
            config.setEntityId(valid);
            config.validate(realm);
            assertTrue(config.checkSpidConfiguration());
            assertEquals(valid, config.getEntityId());
        }
        config.setEntityId(" \t ");
        assertInvalidExceptLocalLogout(config);
        config.setEnabled(false);
        config.validate(realm);
    }

    @Test
    public void requiresTheSsoEndpointOnlyForEnabledProviders() {
        var config = imported();
        config.getConfig().remove("singleSignOnServiceUrl");
        assertInvalidExceptLocalLogout(config);
        config.setEnabled(false);
        config.validate(realm);
        config.setEnabled(true);
        for (String endpoint : List.of("", "   ")) {
            config.setSingleSignOnServiceUrl(endpoint);
            assertInvalidExceptLocalLogout(config);
        }
    }

    @Test
    public void rejectsLegacySignatureAlgorithmsAndKeepsTheNativeDefault() {
        var config = imported();
        config.getConfig().remove("signatureAlgorithm");
        config.validate(realm);
        assertEquals(SignatureAlgorithm.RSA_SHA256, factory.create(null, config).getSignatureAlgorithm());
        for (String algorithm : List.of("RSA_SHA256", "RSA_SHA512")) {
            config.setSignatureAlgorithm(algorithm);
            config.validate(realm);
            assertTrue(config.checkSpidConfiguration());
            assertEquals(algorithm, factory.create(null, config).getSignatureAlgorithm().name());
        }
        for (String algorithm : List.of("RSA_SHA1", "unknown", "", "  ")) {
            config.setSignatureAlgorithm(algorithm);
            assertInvalidExceptLocalLogout(config);
        }
    }

    @Test
    public void rejectsDeclarationReferencesAlongsideTheSpidLevel() {
        var config = imported();
        config.getConfig().remove("authnContextDeclRefs");
        config.validate(realm);
        assertNull(config.getAuthnContextDeclRefs());
        for (String empty : List.of("", "  ", "[]", " [ \t ] ")) {
            config.setAuthnContextDeclRefs(empty);
            assertEquals("[]", factory.create(null, config).getConfig().getAuthnContextDeclRefs());
            config.validate(realm);
            assertEquals("[]", config.getAuthnContextDeclRefs());
        }
        for (String invalid : List.of("[\"urn:example:custom\"]", "[\"\"]", "[null]", "null", "invalid", "[] []")) {
            config.setAuthnContextDeclRefs(invalid);
            assertInvalidExceptLocalLogout(config);
        }
    }

    @Test
    public void transientNameIdRequiresAnAttributePrincipalEvenForStoredAliases() {
        var config = imported();
        config.setPrincipalType(SamlPrincipalType.FRIENDLY_ATTRIBUTE);
        config.validate(realm);
        assertTrue(config.checkSpidConfiguration());
        config.getConfig().remove("principalType");
        assertInvalidExceptLocalLogout(config);
        for (String principal : List.of("SUBJECT", "unknown")) {
            config.getConfig().put("principalType", principal);
            assertInvalidExceptLocalLogout(config);
        }
    }

    @Test
    public void requiresTransientNameIdAndANamedAttributeBeforeLogin() {
        var config = imported();
        config.getConfig().remove("nameIDPolicyFormat");
        assertInvalidExceptLocalLogout(config);
        for (String format : List.of("", JBossSAMLURIConstants.NAMEID_FORMAT_PERSISTENT.get())) {
            config.setNameIDPolicyFormat(format);
            assertInvalidExceptLocalLogout(config);
        }
        config.setNameIDPolicyFormat(JBossSAMLURIConstants.NAMEID_FORMAT_TRANSIENT.get());
        for (var type : List.of(SamlPrincipalType.ATTRIBUTE, SamlPrincipalType.FRIENDLY_ATTRIBUTE)) {
            config.setPrincipalType(type);
            config.getConfig().remove("principalAttribute");
            assertInvalidExceptLocalLogout(config);
            for (String name : List.of("", "   ")) {
                config.setPrincipalAttribute(name);
                assertInvalidExceptLocalLogout(config);
            }
            config.setPrincipalAttribute("fiscalNumber");
            config.validate(realm);
            assertTrue(config.checkSpidConfiguration());
        }
    }

    @Test
    public void permitsNonForcedAuthenticationOnlyAtLevelOne() {
        var config = imported();
        config.getConfig().remove("forceAuthn");
        String low = "https://www.spid.gov.it/SpidL1";
        config.setAuthnContextClassRefs(low);
        config.validate(realm);
        config.setForceAuthn(false);
        assertTrue(config.checkSpidConfiguration());
        String high = "https://www.spid.gov.it/SpidL3";
        for (String refs : List.of(high, "[\"" + low + "\",\"" + high + "\"]")) {
            config.setAuthnContextClassRefs(refs);
            assertInvalidExceptLocalLogout(config);
        }
    }

    @Test
    public void nativeRequestsIncludeTheServiceIndexForImportsAndExistingProviders() throws Exception {
        var config = imported();
        assertEquals("1", config.getConfig().get("attributeConsumingServiceIndex"));
        assertEquals("1", requestIndex(config));
        config.getConfig().remove("attributeConsumingServiceIndex");
        assertEquals("1", requestIndex(config));
        for (int index : List.of(0, 7, 65535)) {
            config.setAttributeConsumingServiceIndex(index);
            assertEquals(Integer.toString(index), requestIndex(config));
        }
        for (String invalid : List.of("", " ", "-1", "x", "65536", "9999999999999")) {
            config.getConfig().put("attributeConsumingServiceIndex", invalid);
            assertInvalidExceptLocalLogout(config);
        }
    }

    private String requestIndex(SpidIdentityProviderConfig config) throws Exception {
        config.validate(realm);
        var request = new SAML2AuthnRequestBuilder().issuer("https://sp.example.org")
                .destination(config.getSingleSignOnServiceUrl())
                .attributeConsumingServiceIndex(config.getAttributeConsumingServiceIndex())
                .toDocument();
        return request.getDocumentElement().getAttribute("AttributeConsumingServiceIndex");
    }

    @Test
    public void incompatibleLegacyAliasesCannotLoginButLocalLogoutStillCompletes() {
        var config = imported();
        config.setAlias("legacy");
        for (String comparison : List.of("maximum", "better")) {
            config.getConfig().put("authnContextComparisonType", comparison);
            assertInvalidExceptLocalLogout(config);
        }
    }

    private void assertInvalidExceptLocalLogout(SpidIdentityProviderConfig config) {
        assertThrows(IllegalArgumentException.class, () -> config.validate(realm));
        var provider = factory.create(null, config);
        assertThrows(IdentityBrokerException.class, () -> provider.performLogin(null));
        assertNull(provider.keycloakInitiatedBrowserLogout(null, null, null, null));
        provider.backchannelLogout(null, null, null, null);
    }

    @Test
    public void normalizesSingleLevelsFromTheAdminConsoleForTheSamlBroker() {
        var config = imported();
        String level = "https://www.spid.gov.it/SpidL3";
        for (String value : List.of(level, "\"" + level + "\"")) {
            config.setAuthnContextClassRefs(value);
            config.validateSpid();
            assertEquals("[\"" + level + "\"]", config.getAuthnContextClassRefs());
            assertEquals(level, config.requestedLevel());
        }
        config.setAuthnContextClassRefs("\"https://www.spid.gov.it/SpidL4\"");
        assertThrows(IllegalArgumentException.class, config::validateSpid);
    }

    @Test
    public void rejectsInvalidLevelsAndMissingIssuerBeforeRedirect() {
        var config = imported();
        config.setIdpEntityId("");
        assertThrows(IllegalArgumentException.class, config::validateSpid);
        config.setIdpEntityId("https://idp.example.org");
        for (String levels : List.of("[]", "null", "[null]", "[\"invalid\"]", "x")) {
            config.setAuthnContextClassRefs(levels);
            assertThrows(levels, IllegalArgumentException.class, config::validateSpid);
        }
        config.setAuthnContextClassRefs("[\"https://www.spid.gov.it/SpidL2\"]");
        config.getConfig().put("authnContextComparisonType", "incorrect");
        assertThrows(IllegalArgumentException.class, config::validateSpid);
    }

    @Test
    public void requiresOneLevelEvenWithForceAuthnAndMinimumComparison() {
        var config = imported();
        for (String comparison : List.of("exact", "minimum")) {
            config.getConfig().put("authnContextComparisonType", comparison);
            for (String second : List.of("SpidL2", "SpidL3")) {
                config.setAuthnContextClassRefs("[\"https://www.spid.gov.it/SpidL2\", \"https://www.spid.gov.it/" + second + "\"]");
                assertInvalidExceptLocalLogout(config);
            }
            config.setAuthnContextClassRefs("[\"https://www.spid.gov.it/SpidL2\"]");
            config.validate(realm);
            assertTrue(config.checkSpidConfiguration());
        }
    }

    @Test
    public void separatesNativeSamlFieldsFromLegacyProperties() throws Exception {
        var nativeFields = factory.getConfigProperties().stream()
                .collect(Collectors.toMap(ProviderConfigProperty::getName, Function.identity()));
        assertEquals("saml-spid", factory.getId());
        assertEquals(ProviderConfigProperty.FILE_TYPE, nativeFields.get("spidIdpMetadata").getType());
        var legacy = new LegacySpidIdentityProviderFactory();
        assertEquals("spid", legacy.getId());
        assertEquals("SAML-SPID", factory.getName());
        assertEquals("SPID (deprecated)", legacy.getName());
        var properties = legacy.getConfigProperties().stream()
                .collect(Collectors.toMap(ProviderConfigProperty::getName, Function.identity()));
        assertFalse(properties.containsKey("spidIdpMetadata"));
        for (var field : legacy.samlProperties()) {
            assertFalse(field.getName(), nativeFields.containsKey(field.getName()));
        }
        assertEquals(factory.parseConfig(null, METADATA), legacy.parseConfig(null, METADATA));
        assertEquals("fiscalNumber", properties.get("principalAttribute").getDefaultValue());
        assertEquals("true", properties.get("validateSignature").getDefaultValue());
        assertEquals(List.of("RSA_SHA256", "RSA_SHA512"), properties.get("signatureAlgorithm").getOptions());
        assertTrue(properties.get("allowedClockSkew").getHelpText().contains("SPID time checks remain strict"));
        assertTrue(properties.get("singleSignOnServiceUrl").isRequired());
        for (String field : List.of("signingCertificate", "nameIDPolicyFormat", "principalAttribute", "authnContextClassRefs")) {
            assertTrue(field, properties.get(field).isRequired());
        }
        for (var field : SpidIdentityProviderConfig.class.getDeclaredFields()) {
            if (field.getType() == String.class) {
                assertTrue(field.getName(), properties.containsKey(field.get(null)));
                assertTrue(field.getName(), nativeFields.containsKey(field.get(null)));
            }
        }
        var config = new SpidIdentityProviderConfig(imported());
        config.setSpPrivate(true);
        config.setBillingAnagraficaCodiceEORI("IT123");
        config.addSigningCertificate("bmV4dA==");
        assertEquals("true", config.getConfig().get("otherContactIsSpPrivate"));
        assertEquals("IT123", config.getConfig().get("billingAnagraficaCodiceEORI"));
        assertArrayEquals(new String[]{"Y2VydA==", "bmV4dA=="}, config.getSigningCertificates());
    }

    private SpidIdentityProviderConfig upload(String xml) {
        var config = factory.createConfig();
        config.setProviderId(factory.getId());
        config.setEnabled(true);
        config.getConfig().put("spidIdpMetadata", xml);
        return config;
    }

    @Test
    public void nativeCreationConsumesMetadataAndRequiresExplicitActivation() {
        var config = upload(METADATA);
        config.setOrganizationNames("it|Comune");
        config.getConfig().put("clientId", "unused");
        config.getConfig().put("clientSecret", "unused");
        config.validate(realm);
        assertFalse(config.isEnabled());
        for (String key : List.of("clientId", "clientSecret", "spidIdpMetadata")) {
            assertFalse(key, config.getConfig().containsKey(key));
        }
        assertEquals("it|Comune", config.getOrganizationNames());
        assertEquals("https://idp.example.org/login", config.getSingleSignOnServiceUrl());
        assertEquals("[]", config.getAuthnContextDeclRefs());
        assertEquals(Integer.valueOf(1), config.getAttributeConsumingServiceIndex());
        config.setEnabled(true);
        config.validate(realm);
        assertTrue(config.isEnabled());
        assertEquals(SpidIdentityProviderConfig.LEVELS.get(1), config.requestedLevel());
        config.setValidateSignature(false);
        assertThrows(IllegalArgumentException.class, () -> config.validate(realm));
    }

    @Test
    public void rejectsInvalidMetadataOrReplacingAnExistingConnectionFromTheCreationField() {
        for (String xml : List.of("<other/>", METADATA.replace("Y2VydA==", ""),
                METADATA.replace("https://idp.example.org/login", "http://idp.example.org/login"))) {
            assertThrows(IllegalArgumentException.class, () -> upload(xml).validate(realm));
        }
        var existing = upload(METADATA);
        existing.setInternalId("existing-id");
        assertThrows(IllegalArgumentException.class, () -> existing.validate(realm));
        var legacy = upload(METADATA);
        legacy.setProviderId("spid");
        assertThrows(IllegalArgumentException.class, () -> legacy.validate(realm));
    }
}
