package org.keycloak.broker.spid;

import static org.junit.Assert.*;

import java.io.ByteArrayInputStream;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

import org.junit.Before;
import org.junit.Test;
import org.keycloak.dom.saml.v2.protocol.AuthnContextComparisonType;
import org.keycloak.dom.saml.v2.protocol.AuthnRequestType;
import org.keycloak.dom.saml.v2.protocol.ResponseType;
import org.keycloak.protocol.saml.SamlProtocol;
import org.keycloak.saml.common.exceptions.ParsingException;
import org.keycloak.saml.processing.core.parsers.saml.SAMLParser;
import org.keycloak.sessions.AuthenticationSessionModel;

public class SpidResponseValidatorTest {
    private static final Instant NOW = Instant.parse("2026-01-01T10:03:05Z");
    private static final String REQUEST = """
            <p:AuthnRequest xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion"
                            ID="_request" Version="2.0" IssueInstant="2026-01-01T10:00:00.500Z"
                            AssertionConsumerServiceURL="https://sp.example.org/acs">
              <s:Issuer>https://sp.example.org</s:Issuer>
              <p:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient"/>
            </p:AuthnRequest>
            """;

    // The validator runs after Keycloak verifies the signatures. These elements test presence only.
    private static final String RESPONSE = """
            <p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion"
                        xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Version="2.0" ID="_response"
                        IssueInstant="2026-01-01T10:02:55Z" InResponseTo="_request" Destination="https://sp.example.org/acs">
              <s:Issuer>https://idp.example.org</s:Issuer>
              <ds:Signature Id="response"/>
              <p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status>
              <s:Assertion Version="2.0" ID="_assertion" IssueInstant="2026-01-01T10:02:54Z">
                <s:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">https://idp.example.org</s:Issuer>
                <ds:Signature Id="assertion"/>
                <s:Subject>
                  <s:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient" NameQualifier="https://idp.example.org">test</s:NameID>
                  <s:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                    <s:SubjectConfirmationData Recipient="https://sp.example.org/acs" InResponseTo="_request"
                                               NotOnOrAfter="2026-01-01T10:06:00Z"/>
                  </s:SubjectConfirmation>
                </s:Subject>
                <s:Conditions NotBefore="2026-01-01T10:02:00Z" NotOnOrAfter="2026-01-01T10:07:00Z">
                  <s:AudienceRestriction><s:Audience>https://sp.example.org</s:Audience></s:AudienceRestriction>
                </s:Conditions>
                <s:AuthnStatement AuthnInstant="2026-01-01T10:02:50Z">
                  <s:AuthnContext><s:AuthnContextClassRef>https://www.spid.gov.it/SpidL2</s:AuthnContextClassRef></s:AuthnContext>
                </s:AuthnStatement>
              </s:Assertion>
            </p:Response>
            """;

    private final SpidIdentityProviderConfig config = new SpidIdentityProviderConfig();
    private final Map<String, String> clientNotes = new HashMap<>();
    private final Map<String, String> authNotes = new HashMap<>();
    private final AuthenticationSessionModel session = (AuthenticationSessionModel) Proxy.newProxyInstance(
            getClass().getClassLoader(), new Class<?>[]{AuthenticationSessionModel.class},
            (proxy, method, args) -> switch (method.getName()) {
                case "getAuthNote" -> authNotes.get(args[0]);
                case "removeAuthNote" -> authNotes.remove(args[0]);
                case "getClientNote" -> clientNotes.get(args[0]);
                case "setClientNote" -> clientNotes.put((String) args[0], (String) args[1]);
                default -> throw new UnsupportedOperationException(method.getName());
            });

    private static Object parse(String xml) throws ParsingException {
        return SAMLParser.getInstance().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }

    private String validate(String xml) throws ParsingException {
        return SpidResponseValidator.validate((ResponseType) parse(xml), config, session, NOW);
    }

    @Before
    public void prepareRequest() throws ParsingException {
        config.setAlias("sample");
        config.setIdpEntityId("https://idp.example.org");
        config.setAuthnContextClassRefs("[\"https://www.spid.gov.it/SpidL2\"]");
        authNotes.put(SpidRequestPreprocessor.PENDING, config.getAlias());
        var request = (AuthnRequestType) parse(REQUEST);
        new SpidRequestPreprocessor().beforeSendingLoginRequest(request, session);
        clientNotes.put(SamlProtocol.SAML_REQUEST_ID_BROKER, request.getID());
    }

    @Test
    public void matchesTheOriginalRequestAndRequiresBothSignatures() throws ParsingException {
        assertNull(validate(RESPONSE));
        assertEquals("SpidSamlCheck_02", validate(RESPONSE.replace("<ds:Signature Id=\"response\"/>", "")));
        assertEquals("SpidSamlCheck_03", validate(RESPONSE.replace("<ds:Signature Id=\"assertion\"/>", "")));
        assertEquals("SpidSamlCheck_18", validate(RESPONSE.replaceFirst("_request", "_other")));
        assertEquals("SpidSamlCheck_21", validate(RESPONSE.replaceFirst("/acs", "/other")));
        clientNotes.put(SpidRequestPreprocessor.ALIAS, "other");
        assertEquals("SpidSamlCheck_GenericResponseParsingError", validate(RESPONSE));
    }

    @Test
    public void verifiesBothIssuersAndSubjectConfirmation() throws ParsingException {
        assertEquals("SpidSamlCheck_29", validate(RESPONSE.replaceFirst("idp.example.org", "other.example.org")));
        assertEquals("SpidSamlCheck_69", validate(RESPONSE.replace("entity\">https://idp", "entity\">https://other")));
        assertEquals("SpidSamlCheck_42", validate(RESPONSE.replaceFirst("(?s)<s:Subject>.*?</s:Subject>", "")));
        assertEquals("SpidSamlCheck_47", validate(RESPONSE.replace("format:transient", "format:persistent")));
        assertEquals("SpidSamlCheck_4849", validate(RESPONSE.replace("NameQualifier=\"https://idp.example.org\"", "")));
        assertEquals("SpidSamlCheck_59", validate(RESPONSE.replace("Recipient=\"https://sp", "Recipient=\"https://other")));
        assertEquals("SpidSamlCheck_62", validate(RESPONSE.replace("acs\" InResponseTo=\"_request", "acs\" InResponseTo=\"_other")));
    }

    @Test
    public void requiresIdentifiersOnBothTheResponseAndTheAssertion() throws ParsingException {
        assertEquals("SpidSamlCheck_08", validate(RESPONSE.replace("ID=\"_response\"", "ID=\"\"")));
        assertEquals("SpidSamlCheck_33", validate(RESPONSE.replace("ID=\"_assertion\"", "ID=\"\"")));
    }

    @Test
    public void distinguishesOptionalAndRequiredIssuerFormats() throws ParsingException {
        String entity = " Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:entity\"";
        assertNull(validate(RESPONSE.replace("<s:Issuer>", "<s:Issuer" + entity + ">")));
        assertEquals("SpidSamlCheck_30", validate(RESPONSE.replace("<s:Issuer>", "<s:Issuer Format=\"urn:other\">")));
        assertEquals("SpidSamlCheck_7071", validate(RESPONSE.replace(entity, "")));
        assertEquals("SpidSamlCheck_72", validate(RESPONSE.replace(entity, " Format=\"urn:other\"")));
    }

    @Test
    public void distinguishesMissingNameIdAndMissingNameIdFormat() throws ParsingException {
        assertEquals("SpidSamlCheck_44", validate(RESPONSE.replaceFirst("<s:NameID .*?</s:NameID>", "")));
        assertEquals("SpidSamlCheck_4546",
                validate(RESPONSE.replace("Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:transient\"", "")));
    }

    @Test
    public void requiresAuthenticationStatementContextAndClassReference() throws ParsingException {
        assertEquals("SpidSamlCheck_89",
                validate(RESPONSE.replaceFirst("(?s)<s:AuthnStatement .*?</s:AuthnStatement>", "")));
        assertEquals("SpidSamlCheck_91", validate(RESPONSE.replaceFirst("<s:AuthnContext>.*?</s:AuthnContext>", "")));
        assertEquals("SpidSamlCheck_93",
                validate(RESPONSE.replaceFirst("<s:AuthnContextClassRef>.*?</s:AuthnContextClassRef>", "")));
    }

    @Test
    public void requiresBearerConfirmationWithExpiringData() throws ParsingException {
        assertEquals("SpidSamlCheck_52",
                validate(RESPONSE.replaceFirst("(?s)<s:SubjectConfirmation .*?</s:SubjectConfirmation>", "")));
        assertEquals("SpidSamlCheck_55", validate(RESPONSE.replace("cm:bearer", "cm:holder-of-key")));
        assertEquals("SpidSamlCheck_56", validate(RESPONSE.replaceFirst("(?s)<s:SubjectConfirmationData .*?/>", "")));
        assertEquals("SpidSamlCheck_64", validate(RESPONSE.replace("NotOnOrAfter=\"2026-01-01T10:06:00Z\"", "")));
    }

    @Test
    public void requiresBothBoundsOnAssertionConditions() throws ParsingException {
        assertEquals("SpidSamlCheck_74", validate(RESPONSE.replaceFirst("(?s)<s:Conditions .*?</s:Conditions>", "")));
        assertEquals("SpidSamlCheck_7576", validate(RESPONSE.replace("NotBefore=\"2026-01-01T10:02:00Z\"", "")));
        assertEquals("SpidSamlCheck_7980", validate(RESPONSE.replace("NotOnOrAfter=\"2026-01-01T10:07:00Z\"", "")));
    }

    @Test
    public void rejectsFutureIssueInstantsEvenInsideTheThreeMinuteWindow() throws ParsingException {
        Instant now = Instant.parse("2026-01-01T10:02:55Z");
        var response = (ResponseType) parse(RESPONSE);
        assertNull(SpidResponseValidator.validate(response, config, session, now));
        assertEquals("SpidSamlCheck_15",
                SpidResponseValidator.validate(response, config, session, now.minusSeconds(1)));
        var futureAssertion = (ResponseType) parse(RESPONSE.replace("10:02:54Z", "10:02:56Z"));
        assertEquals("SpidSamlCheck_40", SpidResponseValidator.validate(futureAssertion, config, session, now));
    }

    @Test
    public void enforcesTimeWindowAndExclusiveExpiration() throws ParsingException {
        assertEquals("SpidSamlCheck_14", validate(RESPONSE.replace("10:02:55Z", "10:00:00Z")));
        assertNull(validate(RESPONSE.replace("10:02:55Z", "10:03:00Z")));
        assertEquals("SpidSamlCheck_15", validate(RESPONSE.replace("10:02:55Z", "10:03:01Z")));
        assertEquals("SpidSamlCheck_39", validate(RESPONSE.replace("10:02:54Z", "09:59:59Z")));
        assertEquals("SpidSamlCheck_40", validate(RESPONSE.replace("10:02:54Z", "10:03:01Z")));
        assertEquals("SpidSamlCheck_66", validate(RESPONSE.replace("10:06:00Z", "10:03:05Z")));
        assertEquals("SpidSamlCheck_78", validate(RESPONSE.replace("10:02:00Z", "10:03:06Z")));
        assertEquals("SpidSamlCheck_82", validate(RESPONSE.replace("10:07:00Z", "10:03:05Z")));
    }

    @Test
    public void keepsSpidTimeChecksStrictWhenTheNativeBrokerAllowsClockSkew() throws ParsingException {
        config.setAllowedClockSkew(60);
        assertNull(validate(RESPONSE));
        // Both timestamps are within the native tolerance, two seconds beyond the SPID limit.
        assertEquals("SpidSamlCheck_78", validate(RESPONSE.replace("10:02:00Z", "10:03:07Z")));
        assertEquals("SpidSamlCheck_82", validate(RESPONSE.replace("10:07:00Z", "10:03:03Z")));
    }

    @Test
    public void acceptsMillisecondIssueInstantsWithoutRoundingTheTimeWindow() throws ParsingException {
        // SPID SAML Check 2.2.5 case 110 uses the same timestamp for the response and assertion.
        String response = RESPONSE.replace("10:02:55Z", "10:02:55.123Z").replace("10:02:54Z", "10:02:55.123Z");
        assertNull(validate(response));
        assertNull(validate(response.replace("10:02:55.123Z", "10:00:00.001Z")));
        assertNull(validate(response.replace("10:02:55.123Z", "10:03:00.000Z")));
        assertEquals("SpidSamlCheck_15", validate(RESPONSE.replace("10:02:55Z", "10:03:00.001Z")));
        assertEquals("SpidSamlCheck_40", validate(RESPONSE.replace("10:02:54Z", "10:03:00.001Z")));
    }

    @Test
    public void requiresTheSpInEveryAudienceRestriction() throws ParsingException {
        assertEquals("SpidSamlCheck_84", validate(RESPONSE.replaceFirst("<s:AudienceRestriction>.*?</s:AudienceRestriction>", "")));
        String other = "<s:AudienceRestriction><s:Audience>https://other.example.org</s:Audience></s:AudienceRestriction>";
        assertEquals("SpidSamlCheck_87", validate(RESPONSE.replace("</s:Conditions>", other + "</s:Conditions>")));
    }

    @Test
    public void distinguishesExactAndMinimumSpidLevels() throws ParsingException {
        config.setAuthnContextComparisonType(AuthnContextComparisonType.EXACT);
        assertEquals("SpidSamlCheck_94", validate(RESPONSE.replace("SpidL2", "SpidL3")));
        config.setAuthnContextComparisonType(AuthnContextComparisonType.MINIMUM);
        assertNull(validate(RESPONSE));
        assertNull(validate(RESPONSE.replace("SpidL2", "SpidL3")));
        assertEquals("SpidSamlCheck_94", validate(RESPONSE.replace("SpidL2", "SpidL1")));
        assertEquals("SpidSamlCheck_94", validate(RESPONSE.replace("SpidL2", "SpidL4")));
    }

    @Test
    public void qualifiesOnlyThePendingSpidRequest() throws ParsingException {
        assertFalse(authNotes.containsKey(SpidRequestPreprocessor.PENDING));
        var request = (AuthnRequestType) parse(REQUEST);
        var preprocessor = new SpidRequestPreprocessor();
        clientNotes.clear();
        preprocessor.beforeSendingLoginRequest(request, session);
        assertNull(request.getIssuer().getNameQualifier());
        assertNull(request.getNameIDPolicy().getSPNameQualifier());
        assertEquals(500, request.getIssueInstant().getMillisecond());
        assertTrue(clientNotes.isEmpty());

        authNotes.put(SpidRequestPreprocessor.PENDING, "sample");
        preprocessor.beforeSendingLoginRequest(request, session);
        assertEquals("https://sp.example.org", request.getIssuer().getNameQualifier());
        assertEquals("urn:oasis:names:tc:SAML:2.0:nameid-format:entity", request.getIssuer().getFormat().toString());
        assertEquals("https://sp.example.org", request.getNameIDPolicy().getSPNameQualifier());
        assertEquals("2026-01-01T10:00:00Z", clientNotes.get(SpidRequestPreprocessor.ISSUED));
    }
}
