package org.arrowcast.apilink.oauth;

import java.util.Objects;
import java.util.OptionalLong;

import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.spi.ApiLinkException;
import org.arrowcast.apilink.spi.CredentialProvider;
import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Always-on {@link CredentialProvider} serving {@code static-header} services directly,
 * delegating {@code oauth2-client-credentials} services to {@link OAuth2ClientCredentialsCoordinator},
 * and delegating {@code oauth2-authorization-code} services to the conditional
 * {@link OAuth2TokenCoordinator}.
 */
@Component
public class CompositeCredentialProvider implements CredentialProvider {

    private final ApiLinkProperties properties;
    private final ObjectProvider<OAuth2TokenCoordinator> oauthCoordinatorProvider;
    private final OAuth2ClientCredentialsCoordinator clientCredentialsCoordinator;

    @Autowired
    public CompositeCredentialProvider(
            ApiLinkProperties properties,
            ObjectProvider<OAuth2TokenCoordinator> oauthCoordinatorProvider,
            OAuth2ClientCredentialsCoordinator clientCredentialsCoordinator
    ) {
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.oauthCoordinatorProvider = Objects.requireNonNull(
                oauthCoordinatorProvider, "oauthCoordinatorProvider must not be null");
        this.clientCredentialsCoordinator = clientCredentialsCoordinator;
    }

    CompositeCredentialProvider(
            ApiLinkProperties properties,
            ObjectProvider<OAuth2TokenCoordinator> oauthCoordinatorProvider
    ) {
        this(properties, oauthCoordinatorProvider, null);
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

        if (auth.isOAuth2ClientCredentials()) {
            if (clientCredentialsCoordinator == null) {
                throw ApiLinkException.upstreamError(
                        "OAuth 2.0 client-credentials coordinator unavailable for service '" + key.serviceId() + "'",
                        false);
            }
            return clientCredentialsCoordinator.resolve(key);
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

        if (auth.isOAuth2ClientCredentials()) {
            if (clientCredentialsCoordinator == null) {
                throw ApiLinkException.upstreamError(
                        "OAuth 2.0 client-credentials coordinator unavailable for service '" + key.serviceId() + "'",
                        false);
            }
            return clientCredentialsCoordinator.forceRefreshIfVersionMatches(key, expectedVersion);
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
