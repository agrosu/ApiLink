package io.github.agrosu.apilink.server.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

class AdminNotFoundAdviceTest {

	private final AdminNotFoundAdvice advice = new AdminNotFoundAdvice();

	@Test
	void returnsNoStore404ForAdminAndAdminSubpaths() throws Exception {
		for (String path : new String[] { "/admin", "/admin/oauth/status" }) {
			MockHttpServletRequest req = new MockHttpServletRequest("GET", path);
			req.addHeader("X-Correlation-Id", "corr-admin-404");

			ResponseEntity<Map<String, Object>> res = advice.handleAdminNotFound(new RuntimeException("missing"), req);

			assertThat(res.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
			assertThat(res.getHeaders().getFirst(HttpHeaders.CACHE_CONTROL)).isEqualTo("no-store");
			assertThat(res.getHeaders().getFirst("Referrer-Policy")).isEqualTo("no-referrer");
			assertThat(res.getHeaders().getFirst("X-Correlation-Id")).isEqualTo("corr-admin-404");
			assertThat(res.getBody()).containsEntry("error", "NOT_FOUND");
		}
	}

	@Test
	void rethrowsExceptionForNonAdminPathOrNullRequest() {
		IllegalStateException ex = new IllegalStateException("not admin");
		MockHttpServletRequest nonAdmin = new MockHttpServletRequest("GET", "/other");

		assertThatThrownBy(() -> advice.handleAdminNotFound(ex, nonAdmin)).isSameAs(ex);
		assertThatThrownBy(() -> advice.handleAdminNotFound(ex, null)).isSameAs(ex);
	}

}
