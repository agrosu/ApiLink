package io.github.agrosu.apilink.server.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.concurrent.atomic.AtomicReference;

import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.core.Ordered;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class OAuthQueryScrubbingFilterTest {

	@Test
	void nullsQueryStringWhilePreservingParameterAccessAndScrubsMdc() throws Exception {
		OAuthQueryScrubbingFilter filter = new OAuthQueryScrubbingFilter();
		MockHttpServletRequest req = new MockHttpServletRequest("GET", "/oauth/shop/callback");
		req.setQueryString("code=secret&state=st1");
		req.setParameter("code", "secret");
		req.setParameter("state", "st1");

		MDC.put("query", "leaked");
		MDC.put("query_string", "leaked");
		MDC.put("url.query", "leaked");
		AtomicReference<HttpServletRequest> seen = new AtomicReference<>();

		filter.doFilter(req, new MockHttpServletResponse(), (r, s) -> {
			seen.set((HttpServletRequest) r);
			assertThat(MDC.get("query")).isNull();
			assertThat(MDC.get("query_string")).isNull();
			assertThat(MDC.get("url.query")).isNull();
			MDC.put("query", "re-added");
		});

		assertThat(seen.get().getQueryString()).isNull();
		assertThat(seen.get().getParameter("code")).isEqualTo("secret");
		assertThat(req.getAttribute(OAuthQueryScrubbingFilter.SANITIZED_URI_ATTRIBUTE))
			.isEqualTo("/oauth/shop/callback");
		assertThat(MDC.get("query")).isNull();
	}

	@Test
	void cleansMdcEvenWhenFilterChainThrows() {
		OAuthQueryScrubbingFilter filter = new OAuthQueryScrubbingFilter();
		MockHttpServletRequest req = new MockHttpServletRequest("GET", "/oauth/shop/callback");

		assertThatThrownBy(() -> filter.doFilter(req, new MockHttpServletResponse(), (r, s) -> {
			MDC.put("url.query", "secret");
			throw new IllegalStateException("boom");
		})).isInstanceOf(IllegalStateException.class);
		assertThat(MDC.get("url.query")).isNull();
	}

	@Test
	void registersFilterForOAuthWildcardWithExpectedOrder() {
		FilterRegistrationBean<OAuthQueryScrubbingFilter> bean = new OAuthQueryScrubbingFilter.RegistrationConfig()
			.oauthQueryScrubbingFilterRegistration();
		assertThat(bean.getOrder()).isEqualTo(Ordered.HIGHEST_PRECEDENCE + 5);
		assertThat(bean.getUrlPatterns()).containsExactly("/oauth/*");
	}

}
