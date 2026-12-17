package org.arrowcast.apilink.admin;

import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;
import org.arrowcast.apilink.security.McpRequestGuardFilter;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.NoHandlerFoundException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

/**
 * Ensures authenticated {@code /admin/**} requests with no matching controller (for example
 * {@code /admin/oauth/**} when {@code apilink.oauth.enabled=false}) return a clean {@code 404}
 * with {@code Cache-Control: no-store} instead of triggering an internal {@code /error} dispatch
 * that would be masked as {@code 403} by the catch-all security chain.
 */
@RestControllerAdvice
public class AdminNotFoundAdvice {

    @ExceptionHandler({ NoResourceFoundException.class, NoHandlerFoundException.class })
    public ResponseEntity<Map<String, Object>> handleAdminNotFound(
            Exception ex,
            HttpServletRequest request
    ) throws Exception {
        String path = request != null ? request.getRequestURI() : null;
        if (path == null || (!"/admin".equals(path) && !path.startsWith("/admin/"))) {
            throw ex;
        }
        String correlationId = McpRequestGuardFilter.resolveCorrelationId(request);
        HttpHeaders headers = new HttpHeaders();
        headers.set(HttpHeaders.CACHE_CONTROL, "no-store");
        headers.set("Referrer-Policy", "no-referrer");
        headers.set("X-Correlation-Id", correlationId);
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .headers(headers)
                .body(Map.of("error", "NOT_FOUND"));
    }
}
