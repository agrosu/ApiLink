package io.github.agrosu.apilink.server.admin;

import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;
import io.github.agrosu.apilink.gateway.AuditLogger;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.NoHandlerFoundException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

@RestControllerAdvice
public class AdminNotFoundAdvice {

	@ExceptionHandler({ NoResourceFoundException.class, NoHandlerFoundException.class })
	public ResponseEntity<Map<String, Object>> handleAdminNotFound(Exception ex, HttpServletRequest request)
			throws Exception {
		String path = request != null ? request.getRequestURI() : null;
		if (path == null || (!"/admin".equals(path) && !path.startsWith("/admin/"))) {
			throw ex;
		}
		String correlationId = AuditLogger.resolveCorrelationId(request.getHeader("X-Correlation-Id"));
		HttpHeaders headers = new HttpHeaders();
		headers.set(HttpHeaders.CACHE_CONTROL, "no-store");
		headers.set("Referrer-Policy", "no-referrer");
		headers.set("X-Correlation-Id", correlationId);
		return ResponseEntity.status(HttpStatus.NOT_FOUND).headers(headers).body(Map.of("error", "NOT_FOUND"));
	}

}
