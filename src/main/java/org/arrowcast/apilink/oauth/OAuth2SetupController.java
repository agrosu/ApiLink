package org.arrowcast.apilink.oauth;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.gateway.AuditLogger;
import org.arrowcast.apilink.security.McpRequestGuardFilter;
import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.arrowcast.apilink.spi.TokenCipher;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Conditional headless-initiated browser OAuth 2.0 setup and lifecycle controller implementing:
 * <ol>
 *     <li>{@code POST /admin/oauth/{serviceId}/start}, {@code GET /admin/oauth/status},
 *         {@code DELETE /admin/oauth/{serviceId}}, {@code POST /admin/oauth/rotate-keys} (Admin Bearer Auth)</li>
 *     <li>{@code GET /oauth/launch/{ticket}} (One-time ticket → per-service SameSite=Lax cookie + 302 to IdP)</li>
 *     <li>{@code GET /oauth/{serviceId}/callback} (Browser-binding cookie + atomic state consumption → token vault upsert)</li>
 * </ol>
 */
@RestController
@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")
public class OAuth2SetupController {

    public static final String BINDING_COOKIE_NAME = "apilink_oauth_bind";
    private static final int RANDOM_TOKEN_BYTES = 32;
    private static final HexFormat HEX = HexFormat.of();
    private static final Set<String> RESERVED_AUTHORIZE_PARAMS = Set.of(
            "response_type", "client_id", "redirect_uri", "state",
            "scope", "code_challenge", "code_challenge_method"
    );

    private static final String SUCCESS_HTML = """
            <!doctype html>
            <html lang="en"><head><meta charset="utf-8"><title>ApiLink OAuth Connected</title></head>
            <body><h1>Authorization Complete</h1><p>The service has been linked to ApiLink. You may close this tab.</p></body>
            </html>
            """;

    private static final String ERROR_HTML = """
            <!doctype html>
            <html lang="en"><head><meta charset="utf-8"><title>ApiLink OAuth Error</title></head>
            <body><h1>Authorization Failed</h1><p>The authorization request could not be completed. Please start a new link flow from the admin endpoint.</p></body>
            </html>
            """;

    private final ApiLinkProperties properties;
    private final JdbcTokenVault tokenVault;
    private final TokenCipher tokenCipher;
    private final OAuth2TokenClient tokenClient;
    private final OAuth2TokenCoordinator tokenCoordinator;
    private final AuditLogger auditLogger;
    private final boolean localOnlyProfile;
    private final SecureRandom secureRandom;
    private final Clock clock;

    @Autowired
    public OAuth2SetupController(
            ApiLinkProperties properties,
            JdbcTokenVault tokenVault,
            TokenCipher tokenCipher,
            OAuth2TokenClient tokenClient,
            OAuth2TokenCoordinator tokenCoordinator,
            AuditLogger auditLogger,
            Environment environment
    ) {
        this(
                properties,
                tokenVault,
                tokenCipher,
                tokenClient,
                tokenCoordinator,
                auditLogger,
                environment.acceptsProfiles(Profiles.of("local"))
                        && !environment.acceptsProfiles(Profiles.of("prod")),
                new SecureRandom(),
                Clock.systemUTC()
        );
    }

    OAuth2SetupController(
            ApiLinkProperties properties,
            JdbcTokenVault tokenVault,
            TokenCipher tokenCipher,
            OAuth2TokenClient tokenClient,
            OAuth2TokenCoordinator tokenCoordinator,
            AuditLogger auditLogger,
            boolean localOnlyProfile,
            SecureRandom secureRandom,
            Clock clock
    ) {
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.tokenVault = Objects.requireNonNull(tokenVault, "tokenVault must not be null");
        this.tokenCipher = Objects.requireNonNull(tokenCipher, "tokenCipher must not be null");
        this.tokenClient = Objects.requireNonNull(tokenClient, "tokenClient must not be null");
        this.tokenCoordinator = Objects.requireNonNull(tokenCoordinator, "tokenCoordinator must not be null");
        this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger must not be null");
        this.localOnlyProfile = localOnlyProfile;
        this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public static final int KEY_ROTATION_BATCH_SIZE = 100;

    @GetMapping("/admin/oauth/status")
    public ResponseEntity<OAuthStatusResponse> getOAuthStatus(HttpServletRequest request) {
        String correlationId = McpRequestGuardFilter.resolveCorrelationId(request);
        String activeKeyId = properties.oauth().activeKeyId();
        String ownerId = OwnerServiceKey.DEFAULT_OWNER_ID;

        Map<String, OAuthTokenStatusRecord> storedByService = new LinkedHashMap<>();
        for (OAuthTokenStatusRecord record : tokenVault.findAllTokenStatusesByOwner(ownerId)) {
            storedByService.put(record.serviceId(), record);
        }

        List<OAuthServiceStatus> services = properties.services().entrySet().stream()
                .filter(entry -> entry.getValue() != null
                        && entry.getValue().auth() != null
                        && entry.getValue().auth().isOAuth2AuthorizationCode())
                .sorted(Comparator.comparing(Map.Entry::getKey))
                .map(entry -> toServiceStatus(entry.getKey(), storedByService.get(entry.getKey()), activeKeyId))
                .toList();

        return ResponseEntity.ok()
                .headers(noStoreHeaders(correlationId))
                .body(new OAuthStatusResponse(ownerId, activeKeyId, services));
    }

    @DeleteMapping("/admin/oauth/{serviceId}")
    public ResponseEntity<Map<String, Object>> unlinkOAuthService(
            @PathVariable String serviceId,
            HttpServletRequest request
    ) {
        String correlationId = McpRequestGuardFilter.resolveCorrelationId(request);
        ApiLinkProperties.ServiceConfig service = properties.services().get(serviceId);
        if (service == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .headers(noStoreHeaders(correlationId))
                    .body(Map.of("error", "Unknown service: " + serviceId));
        }
        if (service.auth() == null || !service.auth().isOAuth2AuthorizationCode()) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .headers(noStoreHeaders(correlationId))
                    .body(Map.of("error", "Service is not configured for oauth2-authorization-code"));
        }

        OwnerServiceKey key = OwnerServiceKey.forDefaultOwner(serviceId);
        Optional<JdbcTokenVault.DeleteResult> maybeDeleted = tokenCoordinator.tryExecuteWithKeyLock(key, () -> {
            JdbcTokenVault.DeleteResult result = tokenVault.deleteTokenAndPendingFlows(key);
            tokenCoordinator.clearForceRefreshEpoch(key);
            return result;
        });

        if (maybeDeleted.isEmpty()) {
            HttpHeaders headers = noStoreHeaders(correlationId);
            headers.set(HttpHeaders.RETRY_AFTER, "5");
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                    .headers(headers)
                    .body(Map.of("error", "OAuth token lock busy; retry shortly"));
        }

        JdbcTokenVault.DeleteResult deleted = maybeDeleted.get();
        auditLogger.logOAuthUnlinked(
                key.ownerId(),
                serviceId,
                deleted.tokensDeleted(),
                deleted.pendingFlowsDeleted(),
                correlationId
        );

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("serviceId", serviceId);
        body.put("ownerId", key.ownerId());
        body.put("unlinked", deleted.tokensDeleted() > 0 || deleted.pendingFlowsDeleted() > 0);
        body.put("tokensDeleted", deleted.tokensDeleted());
        body.put("pendingFlowsDeleted", deleted.pendingFlowsDeleted());
        body.put("upstreamRevoked", false);

        return ResponseEntity.ok()
                .headers(noStoreHeaders(correlationId))
                .body(body);
    }

    @PostMapping("/admin/oauth/rotate-keys")
    public ResponseEntity<Map<String, Object>> rotateEncryptionKeys(HttpServletRequest request) {
        String activeKeyId = properties.oauth().activeKeyId();
        String correlationId = McpRequestGuardFilter.resolveCorrelationId(request);
        int rotatedCount = 0;
        int skippedCount = 0;
        int failedCount = 0;

        String afterOwnerId = "";
        String afterServiceId = "";
        boolean interrupted = false;
        while (!interrupted) {
            List<OAuthTokenRecord> batch = tokenVault.findTokensNotUsingKey(
                    activeKeyId, afterOwnerId, afterServiceId, KEY_ROTATION_BATCH_SIZE);
            if (batch.isEmpty()) {
                break;
            }
            for (OAuthTokenRecord row : batch) {
                afterOwnerId = row.ownerId();
                afterServiceId = row.serviceId();
                OwnerServiceKey key = new OwnerServiceKey(row.ownerId(), row.serviceId());
                Optional<RotationOutcome> outcome = tokenCoordinator.tryExecuteWithKeyLock(
                        key, () -> rotateSingleToken(key, activeKeyId));
                if (outcome.isEmpty()) {
                    skippedCount++;
                    if (Thread.currentThread().isInterrupted()) {
                        interrupted = true;
                        break;
                    }
                    continue;
                }
                switch (outcome.get()) {
                    case ROTATED -> rotatedCount++;
                    case SKIPPED -> skippedCount++;
                    case FAILED -> failedCount++;
                }
            }
            if (batch.size() < KEY_ROTATION_BATCH_SIZE) {
                break;
            }
        }

        auditLogger.logOAuthKeysRotated(activeKeyId, rotatedCount, skippedCount, failedCount, correlationId);

        return ResponseEntity.ok()
                .headers(noStoreHeaders(correlationId))
                .body(Map.of(
                        "activeKeyId", activeKeyId,
                        "rotatedCount", rotatedCount,
                        "skippedCount", skippedCount,
                        "failedCount", failedCount
                ));
    }

    private RotationOutcome rotateSingleToken(OwnerServiceKey key, String activeKeyId) {
        byte[] accessPlaintext = null;
        byte[] refreshPlaintext = null;
        try {
            Optional<OAuthTokenRecord> currentOpt = tokenVault.findToken(key);
            if (currentOpt.isEmpty()) {
                return RotationOutcome.SKIPPED;
            }
            OAuthTokenRecord current = currentOpt.get();
            if (activeKeyId.equals(current.keyId())) {
                return RotationOutcome.SKIPPED;
            }

            String accessAad = AesGcmKeyRingTokenCipher.accessTokenAad(current.ownerId(), current.serviceId());
            accessPlaintext = tokenCipher.decrypt(
                    current.keyId(), current.accessTokenIv(), current.accessTokenCt(), accessAad);
            TokenCipher.EncryptedPayload reencryptedAccess = tokenCipher.encrypt(
                    activeKeyId, accessPlaintext, accessAad);

            byte[] refreshIv = null;
            byte[] refreshCt = null;
            if (current.hasRefreshToken()) {
                String refreshAad = AesGcmKeyRingTokenCipher.refreshTokenAad(current.ownerId(), current.serviceId());
                refreshPlaintext = tokenCipher.decrypt(
                        current.keyId(), current.refreshTokenIv(), current.refreshTokenCt(), refreshAad);
                TokenCipher.EncryptedPayload reencryptedRefresh = tokenCipher.encrypt(
                        activeKeyId, refreshPlaintext, refreshAad);
                refreshIv = reencryptedRefresh.iv();
                refreshCt = reencryptedRefresh.ciphertext();
            }

            OAuthTokenRecord updated = new OAuthTokenRecord(
                    current.ownerId(),
                    current.serviceId(),
                    current.status(),
                    activeKeyId,
                    reencryptedAccess.iv(),
                    reencryptedAccess.ciphertext(),
                    refreshIv,
                    refreshCt,
                    current.tokenType(),
                    current.scopes(),
                    current.accessTokenExpiresAt(),
                    current.refreshTokenExpiresAt(),
                    current.lastErrorCode(),
                    current.version(),
                    clock.instant()
            );
            return tokenVault.reencryptToken(updated, current.version(), current.keyId())
                    ? RotationOutcome.ROTATED
                    : RotationOutcome.SKIPPED;
        } catch (RuntimeException ex) {
            return RotationOutcome.FAILED;
        } finally {
            if (accessPlaintext != null) {
                Arrays.fill(accessPlaintext, (byte) 0);
            }
            if (refreshPlaintext != null) {
                Arrays.fill(refreshPlaintext, (byte) 0);
            }
        }
    }

    private enum RotationOutcome {
        ROTATED,
        SKIPPED,
        FAILED
    }

    @PostMapping("/admin/oauth/{serviceId}/start")
    public ResponseEntity<Map<String, Object>> startOAuthLink(
            @PathVariable String serviceId,
            HttpServletRequest request
    ) {
        String correlationId = McpRequestGuardFilter.resolveCorrelationId(request);
        ApiLinkProperties.ServiceConfig service = properties.services().get(serviceId);
        if (service == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .headers(noStoreHeaders(correlationId))
                    .body(Map.of("error", "Unknown service: " + serviceId));
        }
        if (service.auth() == null || !service.auth().isOAuth2AuthorizationCode()) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .headers(noStoreHeaders(correlationId))
                    .body(Map.of("error", "Service is not configured for oauth2-authorization-code"));
        }

        String launchTicket = generateRandomBase64Url();
        String launchTicketHash = sha256Hex(launchTicket);

        Instant now = clock.instant();
        Instant expiresAt = now.plusSeconds(properties.oauth().stateTtlSeconds());
        String activeKeyId = properties.oauth().activeKeyId();

        PendingFlowRecord pending = new PendingFlowRecord(
                null,
                launchTicketHash,
                OwnerServiceKey.DEFAULT_OWNER_ID,
                serviceId,
                activeKeyId,
                null,
                null,
                null,
                null,
                expiresAt,
                now
        );
        tokenVault.insertPendingFlow(pending);

        auditLogger.logOAuthLinkStarted(OwnerServiceKey.DEFAULT_OWNER_ID, serviceId, correlationId);

        String publicBaseUrl = trimTrailingSlash(properties.oauth().publicBaseUrl());
        String launchUrl = publicBaseUrl + "/oauth/launch/" + launchTicket;

        return ResponseEntity.ok()
                .headers(noStoreHeaders(correlationId))
                .body(Map.of(
                        "launchUrl", launchUrl,
                        "expiresAt", expiresAt.toString()
                ));
    }

    @GetMapping("/oauth/launch/{ticket}")
    public ResponseEntity<String> launchOAuthFlow(@PathVariable String ticket) {
        if (ticket == null || ticket.isBlank()) {
            return forbiddenHtml();
        }

        String launchTicketHash = sha256Hex(ticket);
        String state = generateRandomBase64Url();
        String stateHash = sha256Hex(state);
        String browserNonce = generateRandomBase64Url();
        String browserBindingHash = sha256Hex(browserNonce);
        String activeKeyId = properties.oauth().activeKeyId();

        final String[] generatedCodeVerifier = new String[1];

        Optional<PendingFlowRecord> maybeFlow = tokenVault.consumeLaunchTicket(launchTicketHash, claimed -> {
            ApiLinkProperties.ServiceConfig service = properties.services().get(claimed.serviceId());
            boolean pkceEnabled = service == null || service.auth() == null || service.auth().effectivePkceEnabled();

            byte[] pkceIv = null;
            byte[] pkceCt = null;
            if (pkceEnabled) {
                String verifier = generateRandomBase64Url();
                generatedCodeVerifier[0] = verifier;
                TokenCipher.EncryptedPayload encryptedVerifier = tokenCipher.encrypt(
                        activeKeyId,
                        verifier.getBytes(StandardCharsets.UTF_8),
                        AesGcmKeyRingTokenCipher.pkceVerifierAad(claimed.ownerId(), claimed.serviceId(), stateHash)
                );
                pkceIv = encryptedVerifier.iv();
                pkceCt = encryptedVerifier.ciphertext();
            }

            return new PendingFlowRecord(
                    stateHash,
                    claimed.launchTicketHash(),
                    claimed.ownerId(),
                    claimed.serviceId(),
                    activeKeyId,
                    pkceIv,
                    pkceCt,
                    browserBindingHash,
                    claimed.launchConsumedAt(),
                    claimed.expiresAt(),
                    claimed.createdAt()
            );
        });

        if (maybeFlow.isEmpty()) {
            return forbiddenHtml();
        }

        PendingFlowRecord flow = maybeFlow.get();
        ApiLinkProperties.ServiceConfig service = properties.services().get(flow.serviceId());
        if (service == null || service.auth() == null || !service.auth().isOAuth2AuthorizationCode()) {
            return forbiddenHtml();
        }

        ApiLinkProperties.AuthConfig auth = service.auth();
        String redirectUri = callbackUrl(flow.serviceId());

        UriComponentsBuilder authorizeUri = UriComponentsBuilder.fromUriString(auth.authorizeUrl())
                .queryParam("response_type", "code")
                .queryParam("client_id", auth.clientId())
                .queryParam("redirect_uri", redirectUri)
                .queryParam("state", state);

        if (!auth.scopes().isEmpty()) {
            authorizeUri.queryParam("scope", String.join(auth.effectiveScopeDelimiter(), auth.scopes()));
        }
        if (generatedCodeVerifier[0] != null) {
            authorizeUri.queryParam("code_challenge", pkceS256Challenge(generatedCodeVerifier[0]));
            authorizeUri.queryParam("code_challenge_method", "S256");
        }
        for (Map.Entry<String, String> extra : auth.extraAuthorizeParams().entrySet()) {
            if (extra.getKey() != null
                    && !RESERVED_AUTHORIZE_PARAMS.contains(extra.getKey().toLowerCase(Locale.ROOT))
                    && extra.getValue() != null) {
                authorizeUri.queryParam(extra.getKey(), extra.getValue());
            }
        }

        ResponseCookie cookie = ResponseCookie.from(BINDING_COOKIE_NAME, browserNonce)
                .httpOnly(true)
                .secure(!localOnlyProfile)
                .sameSite("Lax")
                .path(callbackCookiePath(flow.serviceId()))
                .maxAge(Duration.ofSeconds(properties.oauth().stateTtlSeconds()))
                .build();

        HttpHeaders headers = noStoreHeaders();
        headers.setLocation(authorizeUri.encode(StandardCharsets.UTF_8).build().toUri());
        headers.add(HttpHeaders.SET_COOKIE, cookie.toString());

        return new ResponseEntity<>(headers, HttpStatus.FOUND);
    }

    @GetMapping("/oauth/{serviceId}/callback")
    public ResponseEntity<String> handleOAuthCallback(
            @PathVariable String serviceId,
            @RequestParam(name = "code", required = false) String code,
            @RequestParam(name = "state", required = false) String state,
            @RequestParam(name = "error", required = false) String error,
            HttpServletRequest request
    ) {
        ApiLinkProperties.ServiceConfig service = properties.services().get(serviceId);
        if (service == null || service.auth() == null || !service.auth().isOAuth2AuthorizationCode()) {
            return forbiddenHtml();
        }

        String correlationId = UUID.randomUUID().toString();
        ResponseCookie clearCookie = clearBindingCookie(serviceId);
        String cookieNonce = extractBindingCookie(request);

        if (error != null && !error.isBlank()) {
            boolean deleted = false;
            if (state != null && !state.isBlank() && cookieNonce != null && !cookieNonce.isBlank()) {
                deleted = tokenVault.deletePendingStateIfPresent(
                        sha256Hex(state), serviceId, sha256Hex(cookieNonce));
            }
            auditLogger.logOAuthLinkFailed(
                    OwnerServiceKey.DEFAULT_OWNER_ID,
                    serviceId,
                    sanitizeErrorCode(error),
                    correlationId
            );
            HttpHeaders headers = noStoreHtmlHeaders();
            if (deleted) {
                headers.add(HttpHeaders.SET_COOKIE, clearCookie.toString());
            }
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .headers(headers)
                    .body(ERROR_HTML);
        }

        if (code == null || code.isBlank()
                || state == null || state.isBlank()
                || cookieNonce == null || cookieNonce.isBlank()) {
            auditLogger.logOAuthLinkFailed(
                    OwnerServiceKey.DEFAULT_OWNER_ID, serviceId, "missing_callback_binding", correlationId);
            return forbiddenHtml();
        }

        String stateHash = sha256Hex(state);
        String browserBindingHash = sha256Hex(cookieNonce);
        Optional<PendingFlowRecord> maybeFlow = tokenVault.consumePendingState(stateHash, serviceId, browserBindingHash);
        if (maybeFlow.isEmpty()) {
            auditLogger.logOAuthLinkFailed(
                    OwnerServiceKey.DEFAULT_OWNER_ID, serviceId, "invalid_or_replayed_state", correlationId);
            return forbiddenHtml();
        }

        PendingFlowRecord flow = maybeFlow.get();
        String codeVerifier = null;
        if (flow.hasPkceVerifier()) {
            byte[] verifierBytes = tokenCipher.decrypt(
                    flow.keyId(),
                    flow.pkceVerifierIv(),
                    flow.pkceVerifierCt(),
                    AesGcmKeyRingTokenCipher.pkceVerifierAad(flow.ownerId(), flow.serviceId(), flow.stateHash())
            );
            try {
                codeVerifier = new String(verifierBytes, StandardCharsets.UTF_8);
            } finally {
                Arrays.fill(verifierBytes, (byte) 0);
            }
        }

        OAuth2TokenClient.TokenResponse tokenResponse;
        try {
            tokenResponse = tokenClient.exchangeAuthorizationCode(
                    serviceId, code, callbackUrl(serviceId), codeVerifier);
        } catch (OAuth2TokenClient.TokenExchangeException ex) {
            auditLogger.logOAuthLinkFailed(flow.ownerId(), serviceId, ex.errorCode(), correlationId);
            HttpHeaders headers = noStoreHtmlHeaders();
            headers.add(HttpHeaders.SET_COOKIE, clearCookie.toString());
            return ResponseEntity.status(HttpStatus.BAD_GATEWAY)
                    .headers(headers)
                    .body(ERROR_HTML);
        }

        String activeKeyId = properties.oauth().activeKeyId();
        byte[] accessBytes = tokenResponse.accessToken().getBytes(StandardCharsets.UTF_8);
        TokenCipher.EncryptedPayload encryptedAccess;
        try {
            encryptedAccess = tokenCipher.encrypt(
                    activeKeyId,
                    accessBytes,
                    AesGcmKeyRingTokenCipher.accessTokenAad(flow.ownerId(), serviceId)
            );
        } finally {
            Arrays.fill(accessBytes, (byte) 0);
        }
        byte[] refreshIv = null;
        byte[] refreshCt = null;
        if (tokenResponse.refreshToken() != null && !tokenResponse.refreshToken().isBlank()) {
            byte[] refreshBytes = tokenResponse.refreshToken().getBytes(StandardCharsets.UTF_8);
            try {
                TokenCipher.EncryptedPayload encryptedRefresh = tokenCipher.encrypt(
                        activeKeyId,
                        refreshBytes,
                        AesGcmKeyRingTokenCipher.refreshTokenAad(flow.ownerId(), serviceId)
                );
                refreshIv = encryptedRefresh.iv();
                refreshCt = encryptedRefresh.ciphertext();
            } finally {
                Arrays.fill(refreshBytes, (byte) 0);
            }
        }

        OAuthTokenRecord tokenRecord = new OAuthTokenRecord(
                flow.ownerId(),
                serviceId,
                OAuthTokenRecord.Status.ACTIVE,
                activeKeyId,
                encryptedAccess.iv(),
                encryptedAccess.ciphertext(),
                refreshIv,
                refreshCt,
                tokenResponse.tokenType(),
                tokenResponse.scopes(),
                tokenResponse.accessTokenExpiresAt(),
                tokenResponse.refreshTokenExpiresAt(),
                null,
                0L,
                clock.instant()
        );
        OwnerServiceKey key = new OwnerServiceKey(flow.ownerId(), serviceId);
        Optional<Boolean> upserted = tokenCoordinator.tryExecuteWithKeyLock(key, () -> {
            tokenVault.upsertInitialToken(tokenRecord);
            tokenCoordinator.clearForceRefreshEpoch(key);
            return Boolean.TRUE;
        });
        if (upserted.isEmpty()) {
            auditLogger.logOAuthLinkFailed(flow.ownerId(), serviceId, "token_lock_busy", correlationId);
            HttpHeaders headers = noStoreHtmlHeaders();
            headers.add(HttpHeaders.SET_COOKIE, clearCookie.toString());
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                    .headers(headers)
                    .body(ERROR_HTML);
        }

        auditLogger.logOAuthLinkCompleted(flow.ownerId(), serviceId, correlationId);

        HttpHeaders headers = noStoreHtmlHeaders();
        headers.add(HttpHeaders.SET_COOKIE, clearCookie.toString());
        return ResponseEntity.ok()
                .headers(headers)
                .body(SUCCESS_HTML);
    }

    private ResponseCookie clearBindingCookie(String serviceId) {
        return ResponseCookie.from(BINDING_COOKIE_NAME, "")
                .httpOnly(true)
                .secure(!localOnlyProfile)
                .sameSite("Lax")
                .path(callbackCookiePath(serviceId))
                .maxAge(Duration.ZERO)
                .build();
    }

    private String callbackCookiePath(String serviceId) {
        String url = callbackUrl(serviceId);
        try {
            String rawPath = URI.create(url).getRawPath();
            if (rawPath != null && !rawPath.isBlank()) {
                return rawPath;
            }
        } catch (IllegalArgumentException ignored) {
            // Fall through to direct callback path
        }
        return callbackPath(serviceId);
    }

    private String callbackUrl(String serviceId) {
        return trimTrailingSlash(properties.oauth().publicBaseUrl()) + callbackPath(serviceId);
    }

    private static String callbackPath(String serviceId) {
        return "/oauth/" + serviceId + "/callback";
    }

    private static String extractBindingCookie(HttpServletRequest request) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return null;
        }
        for (Cookie cookie : cookies) {
            if (BINDING_COOKIE_NAME.equals(cookie.getName())) {
                return cookie.getValue();
            }
        }
        return null;
    }

    private String generateRandomBase64Url() {
        byte[] bytes = new byte[RANDOM_TOKEN_BYTES];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HEX.formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    static String pkceS256Challenge(String verifier) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hashed);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static String sanitizeErrorCode(String error) {
        String cleaned = error.replace('\r', ' ').replace('\n', ' ').trim();
        return cleaned.length() > 64 ? cleaned.substring(0, 64) : cleaned;
    }

    private static String trimTrailingSlash(String url) {
        if (url == null) {
            return "";
        }
        String trimmed = url.trim();
        return trimmed.endsWith("/") ? trimmed.substring(0, trimmed.length() - 1) : trimmed;
    }

    private static OAuthServiceStatus toServiceStatus(
            String serviceId,
            OAuthTokenStatusRecord row,
            String activeKeyId
    ) {
        if (row == null) {
            return new OAuthServiceStatus(
                    serviceId,
                    "UNLINKED",
                    null,
                    false,
                    false,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null
            );
        }
        return new OAuthServiceStatus(
                serviceId,
                row.status().name(),
                row.keyId(),
                !Objects.equals(activeKeyId, row.keyId()),
                row.hasRefreshToken(),
                row.tokenType(),
                row.scopes(),
                formatInstant(row.accessTokenExpiresAt()),
                formatInstant(row.refreshTokenExpiresAt()),
                row.lastErrorCode(),
                row.version(),
                formatInstant(row.updatedAt()),
                formatInstant(row.lastRefreshedAt()),
                row.consecutiveRefreshFailures()
        );
    }

    private static String formatInstant(Instant instant) {
        return instant == null ? null : instant.toString();
    }

    private static HttpHeaders noStoreHeaders() {
        HttpHeaders headers = new HttpHeaders();
        headers.set(HttpHeaders.CACHE_CONTROL, "no-store");
        headers.set("Referrer-Policy", "no-referrer");
        return headers;
    }

    private static HttpHeaders noStoreHeaders(String correlationId) {
        HttpHeaders headers = noStoreHeaders();
        if (correlationId != null && !correlationId.isBlank()) {
            headers.set("X-Correlation-Id", correlationId);
        }
        return headers;
    }

    private static HttpHeaders noStoreHtmlHeaders() {
        HttpHeaders headers = noStoreHeaders();
        headers.setContentType(new MediaType(MediaType.TEXT_HTML, StandardCharsets.UTF_8));
        return headers;
    }

    private static ResponseEntity<String> forbiddenHtml() {
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .headers(noStoreHtmlHeaders())
                .body(ERROR_HTML);
    }

    public record OAuthStatusResponse(
            String ownerId,
            String activeKeyId,
            List<OAuthServiceStatus> services
    ) {
        public OAuthStatusResponse {
            services = services == null ? List.of() : List.copyOf(services);
        }
    }

    public record OAuthServiceStatus(
            String serviceId,
            String status,
            String keyId,
            boolean needsKeyRotation,
            boolean hasRefreshToken,
            String tokenType,
            String scopes,
            String accessTokenExpiresAt,
            String refreshTokenExpiresAt,
            String lastErrorCode,
            Long version,
            String updatedAt,
            String lastRefreshedAt,
            Integer consecutiveRefreshFailures
    ) {

        public OAuthServiceStatus(
                String serviceId,
                String status,
                String keyId,
                boolean needsKeyRotation,
                boolean hasRefreshToken,
                String tokenType,
                String scopes,
                String accessTokenExpiresAt,
                String refreshTokenExpiresAt,
                String lastErrorCode,
                Long version,
                String updatedAt
        ) {
            this(serviceId, status, keyId, needsKeyRotation, hasRefreshToken, tokenType, scopes,
                    accessTokenExpiresAt, refreshTokenExpiresAt, lastErrorCode, version, updatedAt,
                    null, null);
        }
    }
}
