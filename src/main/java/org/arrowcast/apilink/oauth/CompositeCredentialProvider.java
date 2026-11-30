package org.arrowcast.apilink.oauth;

import java.util.Objects;
import java.util.OptionalLong;

import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.spi.ApiLinkException;
import org.arrowcast.apilink.spi.CredentialProvider;
import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

/**
 * Always-on {@link CredentialProvider} serving {@code static-header} services directly
 * and delegating {@code oauth2-authorization-code} services to the conditional
 * {@link OAuth2TokenCoordinator}.
 */
@Component
public class CompositeCredentialProvider implements CredentialProvider {

    private final ApiLinkProperties properties;
    private final ObjectProvider<OAuth2TokenCoordinator> oauthCoordinatorProvider;

    public CompositeCredentialProvider(
            ApiLinkProperties properties,
            ObjectProvider<OAuth2TokenCoordinator> oauthCoordinatorProvider
    ) {
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.oauthCoordinatorProvider = Objects.requireNonNull(
                oauthCoordinatorProvider, "oauthCoordinatorProvider must not be null");
    }

    @Override
    public ResolvedCredential resolve(OwnerServiceKey key) {
        Objects.requireNonNull(key, "key must not be null");
        ApiLinkProperties.AuthConfig auth = requireAuthConfig(key.serviceId());

        if (auth.isStaticHeader()) {
            return new ResolvedCredential(
                    auth.headerName(),
                    auth.effectiveHeaderPrefix() + auth.value(),
                    OptionalLong.empty()
            );
        }

        if (auth.isOAuth2AuthorizationCode()) {
            OAuth2TokenCoordinator coordinator = oauthCoordinatorProvider.getIfAvailable();
            if (coordinator == null) {
                throw ApiLinkException.reauthRequired(
                        "OAuth 2.0 token vault is disabled for service '" + key.serviceId() + "'");
            }
            return coordinator.resolve(key);
        }

        throw new IllegalStateException("Unsupported auth type for service '" + key.serviceId() + "': " + auth.type());
    }

    @Override
    public ResolvedCredential forceRefreshIfVersionMatches(OwnerServiceKey key, long expectedVersion) {
        Objects.requireNonNull(key, "key must not be null");
        ApiLinkProperties.AuthConfig auth = requireAuthConfig(key.serviceId());

        if (auth.isStaticHeader()) {
            return resolve(key);
        }

        if (auth.isOAuth2AuthorizationCode()) {
            OAuth2TokenCoordinator coordinator = oauthCoordinatorProvider.getIfAvailable();
            if (coordinator == null) {
                throw ApiLinkException.reauthRequired(
                        "OAuth 2.0 token vault is disabled for service '" + key.serviceId() + "'");
            }
            return coordinator.forceRefreshIfVersionMatches(key, expectedVersion);
        }

        throw new IllegalStateException("Unsupported auth type for service '" + key.serviceId() + "': " + auth.type());
    }

    private ApiLinkProperties.AuthConfig requireAuthConfig(String serviceId) {
        ApiLinkProperties.ServiceConfig service = properties.services().get(serviceId);
        if (service == null || service.auth() == null) {
            throw new IllegalArgumentException("Unknown or unconfigured service: " + serviceId);
        }
        return service.auth();
    }
}
