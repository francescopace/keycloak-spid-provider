package org.keycloak.broker.spid.metadata;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.keycloak.broker.spid.metadata.SpidSpMetadataResourceProvider.enabledProviders;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.broker.spid.mappers.SpidUserAttributeMapper;
import org.keycloak.broker.spid.mappers.SpidUsernameTemplateMapper;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.DefaultKeycloakSession;
import org.keycloak.services.DefaultKeycloakSessionFactory;
import org.keycloak.util.JsonSerialization;

class SpidSpMetadataResourceProviderTest {

    private SpidSpMetadataResourceProvider resourceProvider;

    @BeforeEach
    void init() {
        KeycloakSession session = new DefaultKeycloakSession(new DefaultKeycloakSessionFactory());
        session.setAttribute("TestAttribute", "only4Testing");
        //session.getContext().setRealm();
        resourceProvider = new SpidSpMetadataResourceProvider(session);

    }

    @Test
    void testGetResource() {
        Object actual = resourceProvider.getResource();
        assertInstanceOf(SpidSpMetadataResourceProvider.class, actual);
    }

    private static JsonNode realmTemplate() throws IOException {
        var template = Path.of("docs/template-realm/realm-export.json");
        return JsonSerialization.readValue(Files.readString(template), JsonNode.class);
    }

    @Test
    void templateUsesSamlSpidAndPreservesMappersByAlias() throws IOException {
        var realm = realmTemplate();
        var mappers = new HashMap<String, Map<String, Integer>>();
        for (var mapper : realm.path("identityProviderMappers")) {
            mappers.computeIfAbsent(mapper.path("identityProviderAlias").asText(), key -> new HashMap<>())
                    .merge(mapper.path("identityProviderMapper").asText(), 1, Integer::sum);
        }
        var expected = Map.of(SpidUserAttributeMapper.PROVIDER_ID, 4, SpidUsernameTemplateMapper.PROVIDER_ID, 1);
        assertEquals(12, mappers.size());
        for (var entry : realm.path("identityProviders")) {
            var alias = entry.path("alias").asText();
            assertEquals("saml-spid", entry.path("providerId").asText(), alias);
            assertEquals(expected, mappers.get(alias), alias);
        }
    }

    @Test
    void templateAndLegacyRealmsExposeTheSameEnabledAliases() throws IOException {
        var providers = new ArrayList<IdentityProviderModel>();
        for (var entry : realmTemplate().path("identityProviders")) {
            providers.add(provider(entry.path("alias").asText(), entry.path("providerId").asText(),
                    entry.path("enabled").asBoolean()));
        }
        assertEquals(List.of("spidtestidp"), aliases(providers.stream()));
        providers.forEach(model -> model.setEnabled(true));
        var expected = List.of("arubaid", "etnaid", "infocamereid", "infocertid", "lepidaid", "namirialid",
                "posteid", "sielteid", "spiditaliaid", "spidtestidp", "teamsystemid", "timid");
        assertEquals(expected, aliases(providers.stream()));

        // Realms imported from the previous template still use the original provider ID.
        providers.forEach(model -> model.setProviderId("spid"));
        assertEquals(expected, aliases(providers.stream()));
    }

    @Test
    void mixedProvidersKeepAlphabeticalAcsOrderRegardlessOfGuiAndInputOrder() {
        var first = provider("alpha", "spid", true);
        var middle = provider("middle", "saml-spid", true);
        var last = provider("zeta", "spid", true);
        var disabled = provider("disabled", "saml-spid", false);
        var other = provider("unrelated", "saml", true);
        first.getConfig().put("guiOrder", "2");
        last.getConfig().put("guiOrder", "1");

        var expected = List.of("alpha", "middle", "zeta");
        assertEquals(expected, aliases(Stream.of(last, first, disabled, other, middle)));
        assertEquals(expected, aliases(Stream.of(middle, last, first)));
        middle.getConfig().put("guiOrder", "1");
        assertEquals(expected, aliases(Stream.of(last, middle, first)));
    }

    private static List<String> aliases(Stream<IdentityProviderModel> providers) {
        return enabledProviders(providers).stream().map(IdentityProviderModel::getAlias).toList();
    }

    private static IdentityProviderModel provider(String alias, String providerId, boolean enabled) {
        var model = new IdentityProviderModel();
        model.setAlias(alias);
        model.setProviderId(providerId);
        model.setEnabled(enabled);
        return model;
    }
}
