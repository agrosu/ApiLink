package org.arrowcast.apilink.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Map;
import java.util.OptionalLong;

import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.spi.ApiLinkException;
import org.arrowcast.apilink.spi.CredentialProvider;
import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;

class CompositeCredentialProviderTest {

    private static final String VALID_SHA256 = "e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8";

    @Test
    void resolvesStaticHeadersDirectlyWhenOAuthCoordinatorIsAbsent() {
        ApiLinkProperties props = propertiesWithStaticAndOAuthServices();
        @SuppressWarnings("unchecked")
        ObjectProvider<OAuth2TokenCoordinator> absentCoordinator = mock(ObjectProvider.class);
        when(absentCoordinator.getIfAvailable()).thenReturn(null);

        CompositeCredentialProvider provider = new CompositeCredentialProvider(props, absentCoordinator);

        CredentialProvider.ResolvedCredential bearer = provider.resolve(OwnerServiceKey.forDefaultOwner("inventory"));
        assertThat(bearer.headerName()).isEqualTo("Authorization");
        assertThat(bearer.headerValue()).isEqualTo("Bearer static-bearer-token");
        assertThat(bearer.tokenVersion()).isEmpty();

        CredentialProvider.ResolvedCredential rawApiKey = provider.resolve(OwnerServiceKey.forDefaultOwner("metrics"));
        assertThat(rawApiKey.headerName()).isEqualTo("X-API-Key");
        assertThat(rawApiKey.headerValue()).isEqualTo("raw-api-key-123");
        assertThat(rawApiKey.tokenVersion()).isEmpty();

        assertThatThrownBy(() -> provider.resolve(OwnerServiceKey.forDefaultOwner("shop")))
                .isInstanceOf(ApiLinkException.class)
                .extracting(ex -> ((ApiLinkException) ex).errorCode())
                .isEqualTo(ApiLinkException.ErrorCode.REAUTH_REQUIRED);
    }

    @Test
    void delegatesOAuthServiceToCoordinatorWhenPresent() {
        ApiLinkProperties props = propertiesWithStaticAndOAuthServices();
        OAuth2TokenCoordinator coordinator = mock(OAuth2TokenCoordinator.class);
        @SuppressWarnings("unchecked")
        ObjectProvider<OAuth2TokenCoordinator> presentCoordinator = mock(ObjectProvider.class);
        when(presentCoordinator.getIfAvailable()).thenReturn(coordinator);

        OwnerServiceKey shopKey = OwnerServiceKey.forDefaultOwner("shop");
        CredentialProvider.ResolvedCredential expected = new CredentialProvider.ResolvedCredential(
                "Authorization", "Bearer oauth-access-token", OptionalLong.of(4L));
        when(coordinator.resolve(shopKey)).thenReturn(expected);
        when(coordinator.forceRefreshIfVersionMatches(shopKey, 4L)).thenReturn(
                new CredentialProvider.ResolvedCredential("Authorization", "Bearer oauth-fresh", OptionalLong.of(5L)));

        CompositeCredentialProvider provider = new CompositeCredentialProvider(props, presentCoordinator);

        assertThat(provider.resolve(shopKey)).isEqualTo(expected);
        assertThat(provider.forceRefreshIfVersionMatches(shopKey, 4L).tokenVersion()).isEqualTo(OptionalLong.of(5L));

        assertThatThrownBy(() -> provider.resolve(OwnerServiceKey.forDefaultOwner("unknown")))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void delegatesClientCredentialsServiceToCoordinatorEvenWhenOAuthVaultIsDisabled() {
        ApiLinkProperties base = propertiesWithStaticAndOAuthServices();
        ApiLinkProperties.ExposeConfig expose = new ApiLinkProperties.ExposeConfig(
                List.of("listOrders"), List.of(), List.of());
        ApiLinkProperties.ServiceConfig billing = new ApiLinkProperties.ServiceConfig(
                "classpath:specs/local-mock-commerce-oas30.yaml", VALID_SHA256,
                "https://api.billing.example.com", List.of("api.billing.example.com", "auth.billing.example.com"),
                null, null,
                new ApiLinkProperties.AuthConfig(
                        "oauth2-client-credentials",
                        null,
                        "https://auth.billing.example.com/oauth/token",
                        "billing-id", "billing-secret", "client_secret_basic",
                        List.of("invoices.read"), " ", null, 60,
                        Map.of(), Map.of(), null, null, null),
                expose);
        ApiLinkProperties props = new ApiLinkProperties(
                base.schemaVersion(), base.security(),
                new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
                base.defaults(),
                Map.of("billing", billing)
        );

        @SuppressWarnings("unchecked")
        ObjectProvider<OAuth2TokenCoordinator> absentVaultCoordinator = mock(ObjectProvider.class);
        when(absentVaultCoordinator.getIfAvailable()).thenReturn(null);
        OAuth2ClientCredentialsCoordinator m2mCoordinator = mock(OAuth2ClientCredentialsCoordinator.class);
        OwnerServiceKey billingKey = OwnerServiceKey.forDefaultOwner("billing");
        CredentialProvider.ResolvedCredential tok1 = new CredentialProvider.ResolvedCredential(
                "Authorization", "Bearer m2m-1", OptionalLong.of(1L));
        CredentialProvider.ResolvedCredential tok2 = new CredentialProvider.ResolvedCredential(
                "Authorization", "Bearer m2m-2", OptionalLong.of(2L));
        when(m2mCoordinator.resolve(billingKey)).thenReturn(tok1);
        when(m2mCoordinator.forceRefreshIfVersionMatches(billingKey, 1L)).thenReturn(tok2);

        CompositeCredentialProvider provider = new CompositeCredentialProvider(
                props, absentVaultCoordinator, m2mCoordinator);

        assertThat(provider.resolve(billingKey)).isEqualTo(tok1);
        assertThat(provider.forceRefreshIfVersionMatches(billingKey, 1L)).isEqualTo(tok2);
    }

    private static ApiLinkProperties propertiesWithStaticAndOAuthServices() {
        ApiLinkProperties.ExposeConfig expose = new ApiLinkProperties.ExposeConfig(
                List.of("listOrders"), List.of(), List.of());

        ApiLinkProperties.ServiceConfig inventory = new ApiLinkProperties.ServiceConfig(
                "classpath:specs/local-mock-commerce-oas30.yaml", VALID_SHA256,
                "https://api.inventory.example.com", List.of("api.inventory.example.com"), null, null,
                new ApiLinkProperties.AuthConfig(
                        "static-header", null, null, null, null, null,
                        null, null, null, null, null, null,
                        "Authorization", "Bearer ", "static-bearer-token"),
                expose);

        ApiLinkProperties.ServiceConfig metrics = new ApiLinkProperties.ServiceConfig(
                "classpath:specs/local-mock-commerce-oas30.yaml", VALID_SHA256,
                "https://api.metrics.example.com", List.of("api.metrics.example.com"), null, null,
                new ApiLinkProperties.AuthConfig(
                        "static-header", null, null, null, null, null,
                        null, null, null, null, null, null,
                        "X-API-Key", "", "raw-api-key-123"),
                expose);

        ApiLinkProperties.ServiceConfig shop = new ApiLinkProperties.ServiceConfig(
                "classpath:specs/local-mock-commerce-oas30.yaml", VALID_SHA256,
                "https://api.shop.example.com", List.of("api.shop.example.com", "auth.shop.example.com"), null, null,
                new ApiLinkProperties.AuthConfig(
                        "oauth2-authorization-code",
                        "https://auth.shop.example.com/oauth/authorize",
                        "https://auth.shop.example.com/oauth/token",
                        "client-id", "client-secret", "client_secret_basic",
                        List.of("orders.read"), " ", true, 60,
                        Map.of(), Map.of(), null, null, null),
                expose);

        return new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of("mcp"), List.of("admin"), 65536, List.of()),
                new ApiLinkProperties.OAuthProperties(true, "https://apilink.example.com", 300, 30, "v1", Map.of()),
                ApiLinkProperties.DefaultsProperties.standard(),
                Map.of("inventory", inventory, "metrics", metrics, "shop", shop)
        );
    }
}
