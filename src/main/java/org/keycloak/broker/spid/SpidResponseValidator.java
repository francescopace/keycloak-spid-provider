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

import static org.keycloak.broker.spid.SpidIdentityProviderConfig.LEVELS;

import java.time.DateTimeException;
import java.time.Instant;

import javax.xml.datatype.XMLGregorianCalendar;

import org.keycloak.dom.saml.v2.assertion.AssertionType;
import org.keycloak.dom.saml.v2.assertion.AudienceRestrictionType;
import org.keycloak.dom.saml.v2.assertion.AuthnStatementType;
import org.keycloak.dom.saml.v2.assertion.NameIDType;
import org.keycloak.dom.saml.v2.protocol.AuthnContextComparisonType;
import org.keycloak.dom.saml.v2.protocol.ResponseType;
import org.keycloak.protocol.saml.SamlProtocol;
import org.keycloak.saml.common.constants.JBossSAMLURIConstants;
import org.keycloak.sessions.AuthenticationSessionModel;

/** Extra SPID profile constraints on the same objects authenticated by SAMLEndpoint. */
final class SpidResponseValidator {
    private static final String ENTITY = JBossSAMLURIConstants.NAMEID_FORMAT_ENTITY.get();
    private static final String INVALID = "SpidSamlCheck_GenericResponseParsingError";

    private SpidResponseValidator() {}

    static String validate(ResponseType response, SpidIdentityProviderConfig config,
                           AuthenticationSessionModel auth, Instant now) {
        if (response == null || auth == null || blank(config.getAlias())
                || !config.getAlias().equals(auth.getClientNote(SpidRequestPreprocessor.ALIAS))) {
            return INVALID;
        }
        if (response.getSignature() == null) return "SpidSamlCheck_02";
        if (response.getAssertions().size() != 1) return INVALID;
        AssertionType assertion = response.getAssertions().getFirst().getAssertion();
        if (assertion == null || assertion.getSignature() == null) return "SpidSamlCheck_03";
        if (blank(response.getID())) return "SpidSamlCheck_08";
        if (blank(assertion.getID())) return "SpidSamlCheck_33";

        String requestId = auth.getClientNote(SamlProtocol.SAML_REQUEST_ID_BROKER);
        String issued = auth.getClientNote(SpidRequestPreprocessor.ISSUED);
        String acs = auth.getClientNote(SpidRequestPreprocessor.ACS);
        String issuer = auth.getClientNote(SpidRequestPreprocessor.ISSUER);
        if (blank(requestId) || blank(issued) || blank(acs) || blank(issuer)) return INVALID;
        if (!requestId.equals(response.getInResponseTo())) return "SpidSamlCheck_18";
        if (response.getDestination() == null || !acs.equals(response.getDestination().toString())) {
            return "SpidSamlCheck_21";
        }

        String idp = config.getIdpEntityId();
        if (blank(idp) || response.getIssuer() == null || !idp.equals(response.getIssuer().getValue())) {
            return "SpidSamlCheck_29";
        }
        if (response.getIssuer().getFormat() != null && !ENTITY.equals(response.getIssuer().getFormat().toString())) {
            return "SpidSamlCheck_30";
        }
        if (assertion.getIssuer() == null || !idp.equals(assertion.getIssuer().getValue())) return "SpidSamlCheck_69";
        if (assertion.getIssuer().getFormat() == null) return "SpidSamlCheck_7071";
        if (!ENTITY.equals(assertion.getIssuer().getFormat().toString())) return "SpidSamlCheck_72";

        try {
            Instant requestTime = Instant.parse(issued);
            Instant responseTime = utc(response.getIssueInstant());
            Instant assertionTime = utc(assertion.getIssueInstant());
            if (!responseTime.isAfter(requestTime)) return "SpidSamlCheck_14";
            if (responseTime.isAfter(requestTime.plusSeconds(180)) || responseTime.isAfter(now)) return "SpidSamlCheck_15";
            if (assertionTime.isBefore(requestTime)) return "SpidSamlCheck_39";
            if (assertionTime.isAfter(requestTime.plusSeconds(180)) || assertionTime.isAfter(now)) return "SpidSamlCheck_40";

            String error = validateSubject(assertion, requestId, acs, now);
            if (error != null) return error;
            error = validateConditions(assertion, issuer, now);
            if (error != null) return error;
            return validateLevel(assertion, config);
        } catch (DateTimeException | IllegalArgumentException e) {
            return INVALID;
        }
    }

    private static String validateSubject(AssertionType assertion, String requestId, String acs, Instant now) {
        var subject = assertion.getSubject();
        if (subject == null) return "SpidSamlCheck_42";
        if (subject.getSubType() == null || !(subject.getSubType().getBaseID() instanceof NameIDType name)) {
            return "SpidSamlCheck_44";
        }
        if (blank(name.getValue())) return "SpidSamlCheck_43";
        if (name.getFormat() == null) return "SpidSamlCheck_4546";
        if (!JBossSAMLURIConstants.NAMEID_FORMAT_TRANSIENT.get().equals(name.getFormat().toString())) {
            return "SpidSamlCheck_47";
        }
        if (blank(name.getNameQualifier())) return "SpidSamlCheck_4849";

        if (subject.getConfirmation().size() != 1) return "SpidSamlCheck_52";
        var confirmation = subject.getConfirmation().getFirst();
        if (!JBossSAMLURIConstants.SUBJECT_CONFIRMATION_BEARER.get().equals(confirmation.getMethod())) {
            return "SpidSamlCheck_55";
        }
        var data = confirmation.getSubjectConfirmationData();
        if (data == null) return "SpidSamlCheck_56";
        if (!acs.equals(data.getRecipient())) return "SpidSamlCheck_59";
        if (!requestId.equals(data.getInResponseTo())) return "SpidSamlCheck_62";
        if (data.getNotOnOrAfter() == null) return "SpidSamlCheck_64";
        if (!now.isBefore(utc(data.getNotOnOrAfter()))) return "SpidSamlCheck_66";
        return null;
    }

    private static String validateConditions(AssertionType assertion, String issuer, Instant now) {
        var conditions = assertion.getConditions();
        if (conditions == null) return "SpidSamlCheck_74";
        if (conditions.getNotBefore() == null) return "SpidSamlCheck_7576";
        if (utc(conditions.getNotBefore()).isAfter(now)) return "SpidSamlCheck_78";
        if (conditions.getNotOnOrAfter() == null) return "SpidSamlCheck_7980";
        if (!now.isBefore(utc(conditions.getNotOnOrAfter()))) return "SpidSamlCheck_82";
        boolean found = false;
        for (var condition : conditions.getConditions()) {
            if (condition instanceof AudienceRestrictionType restriction) {
                found = true;
                if (restriction.getAudience().stream().noneMatch(uri -> issuer.equals(uri.toString()))) {
                    return "SpidSamlCheck_87";
                }
            }
        }
        return found ? null : "SpidSamlCheck_84";
    }

    private static String validateLevel(AssertionType assertion, SpidIdentityProviderConfig config) {
        var statements = assertion.getStatements().stream().filter(AuthnStatementType.class::isInstance)
                .map(AuthnStatementType.class::cast).toList();
        if (statements.size() != 1) return "SpidSamlCheck_89";
        var context = statements.getFirst().getAuthnContext();
        if (context == null) return "SpidSamlCheck_91";
        if (context.getSequence() == null || context.getSequence().getClassRef() == null) return "SpidSamlCheck_93";
        var level = context.getSequence().getClassRef().getValue();
        int actual = level == null ? -1 : LEVELS.indexOf(level.toString());
        if (actual < 0) return "SpidSamlCheck_94";
        boolean minimum = config.getAuthnContextComparisonType() == AuthnContextComparisonType.MINIMUM;
        int required = LEVELS.indexOf(config.requestedLevel());
        return actual == required || (minimum && actual > required) ? null : "SpidSamlCheck_94";
    }

    private static Instant utc(XMLGregorianCalendar time) {
        if (time == null || time.getTimezone() != 0) throw new DateTimeException("Expected a UTC timestamp");
        return Instant.parse(time.toXMLFormat());
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }
}
