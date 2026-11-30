package org.arrowcast.apilink.spi;

/**
 * Immutable per-request execution context propagated from the MCP transport layer
 * through the gateway pipeline and audit logger.
 */
public record ExecutionContext(
        String ownerId,
        String actorType,
        String actorId,
        String correlationId,
        String mcpRequestId,
        String apilinkRequestId
) {

    public ExecutionContext {
        if (ownerId == null || ownerId.isBlank()) {
            throw new IllegalArgumentException("ownerId must not be blank");
        }
        if (actorType == null || actorType.isBlank()) {
            throw new IllegalArgumentException("actorType must not be blank");
        }
        if (actorId == null || actorId.isBlank()) {
            throw new IllegalArgumentException("actorId must not be blank");
        }
        if (apilinkRequestId == null || apilinkRequestId.isBlank()) {
            throw new IllegalArgumentException("apilinkRequestId must not be blank");
        }
    }
}
