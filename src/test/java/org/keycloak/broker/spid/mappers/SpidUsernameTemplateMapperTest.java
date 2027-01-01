package org.keycloak.broker.spid.mappers;

import static org.junit.Assert.*;
import static org.keycloak.broker.saml.SAMLEndpoint.SAML_ASSERTION;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.xml.datatype.DatatypeFactory;

import org.junit.Test;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.IdentityBrokerException;
import org.keycloak.broker.saml.mappers.UsernameTemplateMapper;
import org.keycloak.dom.saml.v2.assertion.AssertionType;
import org.keycloak.dom.saml.v2.assertion.AttributeStatementType;
import org.keycloak.dom.saml.v2.assertion.AttributeType;
import org.keycloak.dom.saml.v2.assertion.NameIDType;
import org.keycloak.dom.saml.v2.assertion.SubjectType;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;

public class SpidUsernameTemplateMapperTest {
    private final SpidUsernameTemplateMapper mapper = new SpidUsernameTemplateMapper();

    private static BrokeredIdentityContext context(AttributeType... attributes) {
        var provider = new IdentityProviderModel();
        provider.setEnabled(true);
        provider.setAlias("sample");
        provider.setProviderId("spid");
        var context = new BrokeredIdentityContext("unchanged", provider);
        var assertion = new AssertionType("id", DatatypeFactory.newDefaultInstance().newXMLGregorianCalendar());
        var statement = new AttributeStatementType();
        for (AttributeType attr : attributes) {
            statement.addAttribute(new AttributeStatementType.ASTChoiceType(attr));
        }
        assertion.addStatement(statement);
        context.getContextData().put(SAML_ASSERTION, assertion);
        return context;
    }

    private static AttributeType attribute(String name, String value) {
        var attribute = new AttributeType(name);
        attribute.addAttributeValue(value);
        return attribute;
    }

    private void map(BrokeredIdentityContext context, Map<String, String> config) {
        var model = new IdentityProviderMapperModel();
        model.setConfig(config);
        mapper.preprocessFederatedIdentity(null, null, model, context);
    }

    @Test
    public void requiresATemplateAndKeepsTheNativeSamlDefaultIntact() {
        var template = mapper.getConfigProperties().stream().filter(p -> p.getName().equals("template"))
                .findFirst().orElseThrow();
        assertTrue(template.isRequired());
        assertEquals("${ATTRIBUTE.fiscalNumber}", template.getDefaultValue());
        assertTrue(template.getHelpText().contains("${ATTRIBUTE.fiscalNumber}"));
        assertFalse(template.getHelpText().contains("${ALIAS}.${NAMEID}"));
        var nativeTemplate = new UsernameTemplateMapper().getConfigProperties().stream()
                .filter(p -> p.getName().equals("template")).findFirst().orElseThrow();
        assertEquals("${ALIAS}.${NAMEID}", nativeTemplate.getDefaultValue());
        for (String value : List.of("", " ", "\t")) {
            var failure = assertThrows(IdentityBrokerException.class, () -> map(context(), Map.of("template", value)));
            assertEquals("SpidMapper_missingTemplate", failure.getMessageCode());
        }
        assertThrows(IdentityBrokerException.class, () -> map(context(), Map.of()));
    }

    @Test
    public void treatsDollarSignsAndBackslashesInSubstitutionsAsLiteralData() {
        var email = attribute("email", "Sales$team$1\\Desk@example.org");
        var ctx = context(attribute("fiscalNumber", "TINIT-XYZ"), email);
        map(ctx, Map.of("template", "${ATTRIBUTE.fiscalNumber | lowercase}-${ATTRIBUTE.email}"));
        assertEquals("xyz-Sales$team$1\\Desk@example.org", ctx.getModelUsername());
        map(ctx, Map.of("template", "${ATTRIBUTE.email | localpart}", "target", "BROKER_ID"));
        assertEquals("Sales$team$1\\Desk", ctx.getId());
        map(ctx, Map.of("template", "${ATTRIBUTE.email | lowercase}", "target", "BROKER_USERNAME"));
        assertEquals("sales$team$1\\desk@example.org", ctx.getUsername());
        assertEquals("Sales$team$1\\Desk@example.org", email.getAttributeValue().getFirst());
        String expression = "${ATTRIBUTE.fiscalNumber | lowercase}@${ALIAS}";
        assertEquals("X$1\\Y", brokerId(expression, Set.of("X$1\\Y"), "X$1\\Y"));
        assertEquals("x$1\\y@sample", brokerId(expression, Set.of(), "X$1\\Y"));
    }

    @Test
    public void quotesAliasAndNameIdOnlyInTheNativeMapperInput() {
        var ctx = context();
        ctx.getIdpConfig().setAlias("office$1");
        var id = new NameIDType();
        id.setValue("session\\id$2");
        var subject = new SubjectType();
        subject.setSubType(new SubjectType.STSubType());
        subject.getSubType().addBaseID(id);
        ((AssertionType) ctx.getContextData().get(SAML_ASSERTION)).setSubject(subject);
        map(ctx, Map.of("template", "${ALIAS}.${NAMEID}"));
        assertEquals("office$1.session\\id$2", ctx.getModelUsername());
        assertEquals("office$1", ctx.getIdpConfig().getAlias());
        assertEquals("session\\id$2", id.getValue());
    }

    @Test
    public void stripsLegacyPrefixesBeforeExpandingTheTemplateWithoutChangingSignedAttributes() {
        for (String value : List.of("TINIT-MiX123", "tinit-MiX123", "TiNiT-MiX123", "MiX123")) {
            var fiscal = attribute("fiscalNumber", value);
            var context = context(fiscal, attribute("other", "TINIT-Keep"));
            Object original = context.getContextData().get(SAML_ASSERTION);
            map(context, Map.of("template", "${ATTRIBUTE.fiscalNumber}"));
            assertEquals("MiX123", context.getModelUsername());
            map(context, Map.of("template", "${ALIAS}.${ATTRIBUTE.fiscalNumber | lowercase}"));
            assertEquals("sample.mix123", context.getModelUsername());
            map(context, Map.of("template", "${ATTRIBUTE.other}.${ATTRIBUTE.fiscalNumber}"));
            assertEquals("Keep.MiX123", context.getModelUsername());
            map(context, Map.of("template", "${ALIAS}.${ATTRIBUTE.fiscalNumber | lowercase}.${ATTRIBUTE.other}"));
            assertEquals("sample.mix123.Keep", context.getModelUsername());
            assertEquals("unchanged", context.getId());
            assertSame(original, context.getContextData().get(SAML_ASSERTION));
            assertEquals(value, fiscal.getAttributeValue().get(0));
        }
    }

    @Test
    public void supportsFriendlyNamesAndBrokerTargets() {
        var fiscal = attribute("urn:example:id", "TINIT-MiX123");
        fiscal.setFriendlyName("fiscalNumber");
        var context = context(fiscal);
        map(context, Map.of("template", "${ATTRIBUTE.fiscalNumber | uppercase}@example.org", "target", "BROKER_ID"));
        assertEquals("MIX123@example.org", context.getId());
        map(context, Map.of("template", "${ATTRIBUTE.fiscalNumber | lowercase}", "target", "BROKER_USERNAME"));
        assertEquals("mix123", context.getUsername());
        assertNull(context.getModelUsername());
    }

    @Test
    public void preservesAllLegacyUsernameTargetsForAlternativeAttributes() {
        var company = attribute("companyFiscalNumber", "TiNiT-Example");
        var ctx = context(company);
        String expression = "${ALIAS}.${ATTRIBUTE.companyFiscalNumber | uppercase}";
        map(ctx, Map.of("template", expression, "target", "BROKER_ID"));
        assertEquals("sample.EXAMPLE", ctx.getId());
        map(ctx, Map.of("template", expression, "target", "BROKER_USERNAME"));
        assertEquals("sample.example", ctx.getUsername());
        map(ctx, Map.of("template", expression, "target", "LOCAL", "syncMode", "FORCE"));
        assertEquals("sample.EXAMPLE", ctx.getModelUsername());
        assertEquals("TiNiT-Example", company.getAttributeValue().get(0));
    }

    @Test
    public void compoundTransformKeepsTheExistingLinkAndRejectsConflicts() {
        String expression = "${ATTRIBUTE.fiscalNumber | lowercase}@${ALIAS}";
        assertEquals("MiX123", brokerId(expression, Set.of("MiX123")));
        assertEquals("mix123@sample", brokerId(expression, Set.of("mix123@sample")));
        assertEquals("mix123@sample", brokerId(expression, Set.of()));
        assertThrows(IdentityBrokerException.class,
                () -> brokerId(expression, Set.of("MiX123", "mix123@sample")));
        // A transform on the alias alone used to swallow the entire user-specific part.
        assertThrows(IdentityBrokerException.class,
                () -> brokerId("${ALIAS | lowercase}.${ATTRIBUTE.fiscalNumber}", Set.of("sample")));
    }

    @Test
    public void neverReusesALinkThatLostThePersonalIdentifier() {
        String expression = "${ATTRIBUTE.companyFiscalNumber | lowercase}.${ATTRIBUTE.fiscalNumber}";
        assertEquals("company.MiX123", brokerId(expression, Set.of()));
        for (String id : List.of("MiX123", "Other456")) {
            var failure = assertThrows(IdentityBrokerException.class,
                    () -> brokerId(expression, Set.of("COMPANY"), id));
            assertEquals("SpidMapper_ambiguousId", failure.getMessageCode());
        }
        assertThrows(IdentityBrokerException.class, () -> brokerId(
                "${ATTRIBUTE.companyFiscalNumber}@${ALIAS | lowercase}.${ATTRIBUTE.fiscalNumber}", Set.of("COMPANY@sample")));
        assertThrows(IdentityBrokerException.class, () -> brokerId(
                "${ATTRIBUTE.companyFiscalNumber | lowercase}.${ATTRIBUTE.other}", Set.of("COMPANY")));
        assertEquals("COMPANY", brokerId("${ATTRIBUTE.companyFiscalNumber | lowercase}@${ALIAS}", Set.of("COMPANY")));
    }

    @Test
    public void recognizesThePersonalIdentifierBeforeAnAliasTransform() {
        String expression = "${ATTRIBUTE.fiscalNumber}@${ALIAS | lowercase}.${ATTRIBUTE.companyFiscalNumber}";
        String previous = "MiX123@sample";
        String current = previous + ".COMPANY";
        assertEquals(previous, brokerId(expression, Set.of(previous)));
        assertEquals(current, brokerId(expression, Set.of(current)));
        assertEquals(current, brokerId(expression, Set.of()));
        assertThrows(IdentityBrokerException.class, () -> brokerId(expression, Set.of(previous, current)));
    }

    @Test
    public void onlyLocalTemplatesWithAFiscalNumberAllowMissingSecondaryAttributes() {
        String template = "${ATTRIBUTE.fiscalNumber | lowercase}-${ATTRIBUTE.companyFiscalNumber}";
        var ctx = context(attribute("fiscalNumber", "TINIT-MiX123"));
        map(ctx, Map.of("template", template));
        assertEquals("mix123-", ctx.getModelUsername());
        for (String target : List.of("BROKER_ID", "BROKER_USERNAME")) {
            var failure = assertThrows(IdentityBrokerException.class,
                    () -> map(ctx, Map.of("template", template, "target", target)));
            assertEquals("SpidMapper_missingAttribute", failure.getMessageCode());
        }
        assertThrows(IdentityBrokerException.class, () -> map(ctx, Map.of("template", "${ALIAS}-${ATTRIBUTE.other}")));
        assertThrows(IdentityBrokerException.class, () -> map(context(), Map.of("template", template)));
        assertEquals("unchanged", ctx.getId());
        assertNull(ctx.getUsername());
    }

    @Test
    public void forceDoesNotRenameALinkedUserFromAPartialTemplate() {
        var model = new IdentityProviderMapperModel();
        model.setConfig(Map.of("template", "${ATTRIBUTE.fiscalNumber}-${ATTRIBUTE.companyFiscalNumber}",
                "target", "LOCAL", "syncMode", "FORCE"));
        var loader = getClass().getClassLoader();
        var realm = (RealmModel) Proxy.newProxyInstance(loader, new Class<?>[]{RealmModel.class},
                (proxy, method, args) -> false);
        var names = new ArrayList<String>();
        var user = (UserModel) Proxy.newProxyInstance(loader, new Class<?>[]{UserModel.class},
                (proxy, method, args) -> {
                    assertEquals("setUsername", method.getName());
                    names.add((String) args[0]);
                    return null;
                });
        for (String company : List.of("TINIT-", "TINIT-COMPANY")) {
            var ctx = context(attribute("fiscalNumber", "TINIT-XYZ"), attribute("companyFiscalNumber", company));
            mapper.preprocessFederatedIdentity(null, realm, model, ctx);
            mapper.updateBrokeredUser(null, realm, user, model, ctx);
        }
        var ctx = context(attribute("fiscalNumber", "TINIT-XYZ"));
        mapper.preprocessFederatedIdentity(null, realm, model, ctx);
        map(ctx, Map.of("template", "${ATTRIBUTE.fiscalNumber}", "target", "BROKER_USERNAME"));
        mapper.updateBrokeredUser(null, realm, user, model, ctx);
        // If a second local mapper supplies a complete username, FORCE can sync it.
        model.setConfig(Map.of("template", "${ATTRIBUTE.fiscalNumber}", "target", "LOCAL", "syncMode", "FORCE"));
        mapper.preprocessFederatedIdentity(null, realm, model, ctx);
        mapper.updateBrokeredUser(null, realm, user, model, ctx);
        assertEquals(List.of("XYZ-COMPANY", "XYZ"), names);
    }

    private String brokerId(String template, Set<String> linkedIds) {
        return brokerId(template, linkedIds, "MiX123");
    }

    private String brokerId(String template, Set<String> linkedIds, String fiscalNumber) {
        var loader = getClass().getClassLoader();
        var users = (UserProvider) Proxy.newProxyInstance(loader, new Class<?>[]{UserProvider.class},
                (proxy, method, args) -> {
                    assertEquals("getUserByFederatedIdentity", method.getName());
                    var link = (FederatedIdentityModel) args[1];
                    assertEquals("sample", link.getIdentityProvider());
                    if (!linkedIds.contains(link.getUserId())) return null;
                    return Proxy.newProxyInstance(loader, new Class<?>[]{UserModel.class},
                            (user, operation, parameters) -> { throw new AssertionError(operation); });
                });
        var session = (KeycloakSession) Proxy.newProxyInstance(loader, new Class<?>[]{KeycloakSession.class},
                (proxy, method, args) -> {
                    assertEquals("users", method.getName());
                    return users;
                });
        var model = new IdentityProviderMapperModel();
        model.setConfig(Map.of("template", template, "target", "BROKER_ID"));
        var ctx = context(attribute("fiscalNumber", "TINIT-" + fiscalNumber),
                attribute("companyFiscalNumber", "TINIT-COMPANY"), attribute("other", "OTHER"));
        mapper.preprocessFederatedIdentity(session, null, model, ctx);
        return ctx.getId();
    }

    @Test
    public void emptyAlternativeAttributeOnlyAffectsTemplatesThatUseIt() {
        var ctx = context(attribute("fiscalNumber", "TINIT-XYZ"), attribute("companyFiscalNumber", "TINIT-"));
        map(ctx, Map.of("template", "${ATTRIBUTE.fiscalNumber}", "target", "BROKER_ID"));
        assertEquals("XYZ", ctx.getId());
        var company = Map.of("template", "${ALIAS}.${ATTRIBUTE.companyFiscalNumber}", "target", "BROKER_ID");
        assertThrows(IdentityBrokerException.class, () -> map(ctx, company));
        assertEquals("XYZ", ctx.getId());
    }

    @Test
    public void neverBuildsAnIdentifierFromAMissingOrEmptyFiscalNumber() {
        var template = Map.of("template", "${ALIAS}.${ATTRIBUTE.fiscalNumber}");
        for (String value : List.of("", " ", "TINIT-", "tinit-  ")) {
            var context = context(attribute("fiscalNumber", value));
            assertThrows(IdentityBrokerException.class, () -> map(context, template));
            assertNull(context.getModelUsername());
        }
        assertThrows(IdentityBrokerException.class, () -> map(context(), template));
        assertThrows(IdentityBrokerException.class, () -> map(context(new AttributeType("fiscalNumber")), template));
    }
}
