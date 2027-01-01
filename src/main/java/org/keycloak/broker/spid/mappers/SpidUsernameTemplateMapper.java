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

package org.keycloak.broker.spid.mappers;

import static org.keycloak.broker.saml.SAMLEndpoint.SAML_ASSERTION;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.IdentityBrokerException;
import org.keycloak.broker.saml.mappers.UsernameTemplateMapper;
import org.keycloak.broker.spid.SpidIdentityProviderFactory;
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
import org.keycloak.provider.ProviderConfigProperty;

public class SpidUsernameTemplateMapper extends UsernameTemplateMapper {
    private static final Pattern TRANSFORM = Pattern.compile("(\\$\\{[^{}|]+\\|\\s*[^{}\\s]+)}(?=\\S*})");
    // Match the variables actually read by the RHBK 26.6 parser, including its greedy transform.
    private static final Pattern VARIABLE = Pattern.compile("\\$\\{([^}]+?)(?:\\s*\\|\\s*\\S+\\s*)?}");
    private static final String FISCAL_NUMBER = "ATTRIBUTE.fiscalNumber";
    private static final String PARTIAL_USERNAME = "spid.partialUsername";
    public static final String[] COMPATIBLE_PROVIDERS =
            SpidIdentityProviderFactory.PROVIDER_IDS.toArray(String[]::new);
    public static final String PROVIDER_ID = "spid-saml-username-idp-mapper";

    public static final class MappingException extends IdentityBrokerException {
        private MappingException(String code) {
            super(code);
            withMessageCode(code);
        }
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String[] getCompatibleProviders() {
        return COMPATIBLE_PROVIDERS;
    }

    @Override
    public String getDisplayType() {
        return "SPID Username Template Importer";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        // The native default includes a transient NameID. Keep the SAML mapper's shared properties intact.
        return super.getConfigProperties().stream().map(property -> TEMPLATE.equals(property.getName())
                ? new ProviderConfigProperty(TEMPLATE, property.getLabel(),
                        "Use a stable SPID attribute, for example ${ATTRIBUTE.fiscalNumber} or "
                                + "${ATTRIBUTE.fiscalNumber | lowercase}@${ALIAS}. Supported transformations "
                                + "include lowercase, uppercase and localpart. For BROKER_ID, avoid "
                                + "NAMEID and UUID because they can change at each login.",
                        property.getType(), "${ATTRIBUTE.fiscalNumber}", false, true)
                : property).toList();
    }

    @Override
    public void preprocessFederatedIdentity(KeycloakSession session, RealmModel realm,
            IdentityProviderMapperModel mapper, BrokeredIdentityContext context) {
        // Other mappers and the broker must still see the original, signed attributes.
        Target target = getTarget(mapper.getConfig().get(TARGET));
        // RHBK 26.6 passes substitutions to Matcher.appendReplacement. Quote only
        // the private inputs to that parser, including the legacy expansion.
        var provider = new IdentityProviderModel(context.getIdpConfig());
        provider.setAlias(Matcher.quoteReplacement(provider.getAlias()));
        var input = new BrokeredIdentityContext(provider);
        var assertion = (AssertionType) context.getContextData().get(SAML_ASSERTION);
        var effective = templateModel(mapper);
        String template = effective.getConfig().get(TEMPLATE);
        var missing = target == Target.LOCAL ? optionalAttributes(template) : new HashSet<String>();
        input.getContextData().put(SAML_ASSERTION, templateAssertion(assertion, missing));
        super.preprocessFederatedIdentity(session, realm, effective, input);

        String value = switch (target) {
            case LOCAL -> input.getModelUsername();
            case BROKER_ID -> input.getId();
            case BROKER_USERNAME -> input.getUsername();
        };
        if (value == null || value.isBlank()) {
            throw new MappingException("SpidMapper_missingAttribute");
        }
        if (target == Target.LOCAL) {
            context.getContextData().put(PARTIAL_USERNAME, !missing.isEmpty());
        }
        if (target == Target.BROKER_ID && effective != mapper) {
            // RHBK's unmodified parser expands these compound templates exactly as the old provider did.
            super.preprocessFederatedIdentity(session, realm, mapper, input);
            String legacy = input.getId();
            if (legacy != null && !legacy.isBlank() && !legacy.equals(value)) {
                value = resolveBrokerId(session, realm, context, mapper.getConfig().get(TEMPLATE), template, value, legacy);
            }
        }
        target.set(context, value);
    }

    @Override
    public void updateBrokeredUser(KeycloakSession session, RealmModel realm, UserModel user,
                                   IdentityProviderMapperModel mapper, BrokeredIdentityContext context) {
        // A missing optional attribute must not rename an existing account under FORCE sync.
        if (!Boolean.TRUE.equals(context.getContextData().get(PARTIAL_USERNAME))) {
            super.updateBrokeredUser(session, realm, user, mapper, context);
        }
    }

    private static Set<String> variables(String template) {
        var names = new HashSet<String>();
        var matcher = VARIABLE.matcher(template);
        while (matcher.find()) {
            names.add(matcher.group(1));
        }
        return names;
    }

    private static Set<String> optionalAttributes(String template) {
        var names = variables(template);
        var optional = new HashSet<String>();
        if (names.contains(FISCAL_NUMBER)) {
            for (String name : names) {
                if (name.startsWith("ATTRIBUTE.") && !name.equals(FISCAL_NUMBER)) {
                    optional.add(name.substring("ATTRIBUTE.".length()));
                }
            }
        }
        return optional;
    }

    private static boolean retainsIdentifier(String original, String normalized) {
        var previous = variables(original);
        var required = variables(normalized);
        // A personal identifier can precede the transformation. A company or surname alone
        // cannot stand in for a personal fiscal number swallowed by the old parser.
        if (required.contains(FISCAL_NUMBER)) {
            return previous.contains(FISCAL_NUMBER);
        }
        // For custom identifiers only the alias may be lost. Links are already scoped to it.
        required.remove("ALIAS");
        return previous.stream().anyMatch(name -> name.startsWith("ATTRIBUTE.")) && previous.containsAll(required);
    }

    private static String resolveBrokerId(KeycloakSession session, RealmModel realm, BrokeredIdentityContext context,
                                          String original, String normalized, String current, String legacy) {
        // Look up only exact federated keys for this alias. Never match local usernames or email addresses.
        var alias = context.getIdpConfig().getAlias();
        var previous = new FederatedIdentityModel(alias, legacy, context.getUsername());
        if (session.users().getUserByFederatedIdentity(realm, previous) == null) {
            return current;
        }
        if (!retainsIdentifier(original, normalized)
                || session.users().getUserByFederatedIdentity(realm, new FederatedIdentityModel(previous, current)) != null) {
            throw new MappingException("SpidMapper_ambiguousId");
        }
        return legacy;
    }

    private static IdentityProviderMapperModel templateModel(IdentityProviderMapperModel mapper) {
        String template = mapper.getConfig().get(TEMPLATE);
        if (template == null || template.isBlank()) {
            throw new MappingException("SpidMapper_missingTemplate");
        }
        // RHBK 26.6 uses a greedy non-whitespace match for a transform name. Terminate it
        // inside the expression so it cannot consume a subsequent template variable.
        String normalized = TRANSFORM.matcher(template).replaceAll("$1 }");
        if (template.equals(normalized)) {
            return mapper;
        }
        var copy = new IdentityProviderMapperModel();
        copy.setConfig(new HashMap<>(mapper.getConfig()));
        copy.getConfig().put(TEMPLATE, normalized);
        return copy;
    }

    private static AssertionType templateAssertion(AssertionType source, Set<String> missing) {
        var result = new AssertionType(source.getID(), source.getIssueInstant());
        var subject = source.getSubject();
        if (subject != null && subject.getSubType() != null
                && subject.getSubType().getBaseID() instanceof NameIDType name && name.getValue() != null) {
            var literal = new NameIDType();
            literal.setValue(Matcher.quoteReplacement(name.getValue()));
            var copy = new SubjectType();
            copy.setSubType(new SubjectType.STSubType());
            copy.getSubType().addBaseID(literal);
            result.setSubject(copy);
        }
        for (var statement : source.getAttributeStatements()) {
            var copy = new AttributeStatementType();
            for (var choice : statement.getAttributes()) {
                AttributeType attr = choice.getAttribute();
                if (attr == null) {
                    continue;
                }
                // Preserve the pre-upgrade prefix removal for all username mapper targets, including FORCE.
                var values = attr.getAttributeValue();
                String value = values.isEmpty() || values.get(0) == null ? "" : values.get(0).toString();
                value = value.replaceFirst("(?i)^TINIT-", "");
                if (value.isBlank() && ("fiscalNumber".equals(attr.getName()) || "fiscalNumber".equals(attr.getFriendlyName()))) {
                    throw new MappingException("SpidMapper_missingAttribute");
                }
                var normalized = new AttributeType(attr.getName());
                normalized.setFriendlyName(attr.getFriendlyName());
                if (!value.isBlank()) {
                    normalized.addAttributeValue(Matcher.quoteReplacement(value));
                    missing.remove(attr.getName());
                    missing.remove(attr.getFriendlyName());
                }
                copy.addAttribute(new AttributeStatementType.ASTChoiceType(normalized));
            }
            result.addStatement(copy);
        }
        // Preserve the old empty expansion only for secondary LOCAL attributes. The
        // native mapper must still reject an absent fiscal number or federated key.
        if (!missing.isEmpty()) {
            var defaults = new AttributeStatementType();
            for (String name : missing) {
                var empty = new AttributeType(name);
                empty.addAttributeValue("");
                defaults.addAttribute(new AttributeStatementType.ASTChoiceType(empty));
            }
            result.addStatement(defaults);
        }
        return result;
    }
}
