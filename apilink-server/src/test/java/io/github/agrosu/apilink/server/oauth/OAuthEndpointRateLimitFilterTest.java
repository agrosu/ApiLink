package io.github.agrosu.apilink.server.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.core.Ordered;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class OAuthEndpointRateLimitFilterTest {

	private static final FilterChain PASS_THROUGH = (req, res) -> {
	};

	@Test
	void rejectsNonPositiveLimits() {
		assertThatThrownBy(() -> new OAuthEndpointRateLimitFilter(0)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> new OAuthEndpointRateLimitFilter(10, 0L)).isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void boundsBucketCacheAcrossManyDistinctClientIps() throws Exception {
		OAuthEndpointRateLimitFilter filter = new OAuthEndpointRateLimitFilter(2, 50L);
		for (int i = 0; i < 300; i++) {
			MockHttpServletRequest req = new MockHttpServletRequest("GET", "/oauth/launch/ticket-" + i);
			req.setRemoteAddr("10.0." + (i / 256) + "." + (i % 256));
			MockHttpServletResponse res = new MockHttpServletResponse();
			filter.doFilter(req, res, PASS_THROUGH);
			assertThat(res.getStatus()).isEqualTo(200);
		}
		assertThat(filter.estimatedBucketCount()).isLessThanOrEqualTo(50L);
	}

	@Test
	void enforces429OnCallbackWithAndWithoutContextPath() throws Exception {
		OAuthEndpointRateLimitFilter filter = new OAuthEndpointRateLimitFilter(2, 50L);
		for (int i = 0; i < 2; i++) {
			MockHttpServletRequest req = new MockHttpServletRequest("GET", "/oauth/shop/callback");
			req.setRemoteAddr("198.51.100.7");
			MockHttpServletResponse res = new MockHttpServletResponse();
			filter.doFilter(req, res, PASS_THROUGH);
			assertThat(res.getStatus()).isEqualTo(200);
		}
		MockHttpServletRequest overflowReq = new MockHttpServletRequest("GET", "/oauth/shop/callback");
		overflowReq.setRemoteAddr("198.51.100.7");
		MockHttpServletResponse overflowRes = new MockHttpServletResponse();
		filter.doFilter(overflowReq, overflowRes, PASS_THROUGH);
		assertThat(overflowRes.getStatus()).isEqualTo(429);
		assertThat(overflowRes.getHeader("Retry-After")).isNotBlank();

		for (int i = 0; i < 2; i++) {
			MockHttpServletRequest ctxReq = new MockHttpServletRequest("GET", "/apilink/oauth/launch/t-" + i);
			ctxReq.setContextPath("/apilink");
			ctxReq.setRemoteAddr("203.0.113.55");
			MockHttpServletResponse ctxRes = new MockHttpServletResponse();
			filter.doFilter(ctxReq, ctxRes, PASS_THROUGH);
			assertThat(ctxRes.getStatus()).isEqualTo(200);
		}
		MockHttpServletRequest ctxOverflowReq = new MockHttpServletRequest("GET", "/apilink/oauth/shop/callback");
		ctxOverflowReq.setContextPath("/apilink");
		ctxOverflowReq.setRemoteAddr("203.0.113.55");
		MockHttpServletResponse ctxOverflowRes = new MockHttpServletResponse();
		filter.doFilter(ctxOverflowReq, ctxOverflowRes, PASS_THROUGH);
		assertThat(ctxOverflowRes.getStatus()).isEqualTo(429);
	}

	@Test
	void passesThroughUnprotectedPathsAndHandlesBlankRemoteAddrAndStripContextPath() throws Exception {
		OAuthEndpointRateLimitFilter filter = new OAuthEndpointRateLimitFilter(1, 10L);
		MockHttpServletRequest other = new MockHttpServletRequest("GET", "/oauth/other");
		MockHttpServletResponse otherRes = new MockHttpServletResponse();
		filter.doFilter(other, otherRes, PASS_THROUGH);
		assertThat(otherRes.getStatus()).isEqualTo(200);

		MockHttpServletRequest blankIp = new MockHttpServletRequest("GET", "/oauth/launch/t1");
		blankIp.setRemoteAddr("");
		MockHttpServletResponse blankRes = new MockHttpServletResponse();
		filter.doFilter(blankIp, blankRes, PASS_THROUGH);
		assertThat(blankRes.getStatus()).isEqualTo(200);

		assertThat(OAuthEndpointRateLimitFilter.stripContextPath(null, "/app")).isNull();
		assertThat(OAuthEndpointRateLimitFilter.stripContextPath("/app", "/app")).isEqualTo("/");
		assertThat(OAuthEndpointRateLimitFilter.isProtectedPublicOAuthPath(null)).isFalse();
		assertThat(OAuthEndpointRateLimitFilter.isProtectedPublicOAuthPath("/oauth/a/b/callback")).isFalse();
	}

	@Test
	void registersFilterForOAuthWildcardUsingConfiguredRateLimit() {
		ApiLinkProperties props = new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536,
						List.of()),
				new ApiLinkProperties.OAuthProperties(true, "https://apilink.example.com", 300, 42, "v1", Map.of()),
				ApiLinkProperties.DefaultsProperties.standard(), Map.of());
		FilterRegistrationBean<OAuthEndpointRateLimitFilter> bean = new OAuthEndpointRateLimitFilter.RegistrationConfig()
			.oauthEndpointRateLimitFilterRegistration(props);
		assertThat(bean.getOrder()).isEqualTo(Ordered.HIGHEST_PRECEDENCE + 10);
		assertThat(bean.getUrlPatterns()).containsExactly("/oauth/*");
	}

}
