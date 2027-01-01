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

import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;

import org.jboss.logging.Logger;
import org.keycloak.broker.spid.SpidIdentityProviderConfig;
import org.keycloak.broker.spid.SpidIdentityProviderFactory;
import org.keycloak.broker.spid.metadata.SpidMetadataExporter.InvalidProviderException;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.IdentityProviderQuery;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.Urls;
import org.keycloak.services.resource.RealmResourceProvider;

@Provider
public class SpidSpMetadataResourceProvider implements RealmResourceProvider {
    private static final Logger LOG = Logger.getLogger(SpidSpMetadataResourceProvider.class);
    private final KeycloakSession session;

    public SpidSpMetadataResourceProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {
        return this;
    }

    @GET
    @Produces({MediaType.APPLICATION_XML, MediaType.TEXT_XML})
    public Response get() {
        List<SpidIdentityProviderConfig> providers;
        try (Stream<IdentityProviderModel> models = session.identityProviders().getAllStream(IdentityProviderQuery.any())) {
            var context = session.getContext();
            providers = enabledProviders(models, Urls.realmIssuer(context.getUri().getBaseUri(), context.getRealm().getName()));
        } catch (InvalidProviderException ex) {
            return ex.response();
        }
        if (providers.isEmpty()) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        return SpidMetadataExporter.exportRealm(session, providers);
    }

    static List<SpidIdentityProviderConfig> enabledProviders(Stream<IdentityProviderModel> models, String realmIssuer) {
        // The first alias owns the shared SP data and its attribute mappers.
        var providers = models.filter(IdentityProviderModel::isEnabled)
                .filter(model -> SpidIdentityProviderFactory.PROVIDER_IDS.contains(model.getProviderId()))
                .sorted(Comparator.comparing(IdentityProviderModel::getAlias))
                .map(SpidIdentityProviderConfig::new)
                .toList();
        if (providers.isEmpty()) {
            return providers;
        }
        var first = providers.getFirst();
        String entityId = SpidMetadataExporter.effectiveEntityId(first, realmIssuer);
        // Never publish a partial set of endpoints: dropping an alias would renumber the ACS indexes.
        for (var provider : providers) {
            if (!provider.checkSpidConfiguration()) {
                throw new InvalidProviderException();
            }
            // All requests must use the single SP and attribute service published in the descriptor.
            if (!entityId.equals(SpidMetadataExporter.effectiveEntityId(provider, realmIssuer))) {
                LOG.warnf("Conflicting SP entity IDs for SPID aliases '%s' and '%s'", first.getAlias(), provider.getAlias());
                throw new InvalidProviderException();
            }
            if (!first.getAttributeConsumingServiceIndex().equals(provider.getAttributeConsumingServiceIndex())) {
                LOG.warnf("Conflicting attribute consuming service indexes for SPID aliases '%s' (%d) and '%s' (%d)",
                        first.getAlias(), first.getAttributeConsumingServiceIndex(),
                        provider.getAlias(), provider.getAttributeConsumingServiceIndex());
                throw new InvalidProviderException();
            }
        }
        return providers;
    }

    @Override
    public void close() {
    }
}
