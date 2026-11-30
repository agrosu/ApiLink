package org.arrowcast.apilink.spi;

/**
 * Security classification for an OpenAPI operation mapped to an MCP tool.
 */
public enum ActionType {
    READ,
    WRITE,
    DESTRUCTIVE,
    UNKNOWN
}
