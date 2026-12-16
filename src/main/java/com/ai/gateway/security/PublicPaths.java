package com.ai.gateway.security;

import java.util.regex.Pattern;
import java.util.Arrays;
import org.springframework.http.HttpMethod;
import org.springframework.http.server.PathContainer;
import org.springframework.stereotype.Component;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

import java.util.List;
import java.util.stream.Stream;

/**
 * Routed paths that need no access token: login and token refresh, and API docs. Mirrors what the services
 * themselves leave open.
 */
@Component
public class PublicPaths {

    private static final String API_SEGMENT = "api";
    private static final String INTERNAL_SEGMENT = "internal";
    private static final Pattern SEGMENT_SEPARATORS = Pattern.compile("[/\\\\]");
    /** Characters that have no place in a decoded segment of a public path (the % catches double encoding). */
    private static final Pattern AMBIGUOUS_CHARACTERS = Pattern.compile("[/\\\\;%]");
    private static final List<String> ROUTED_SERVICES = List.of("users", "warehouse", "company", "attribute", "audit");

    private final List<PathPattern> publicPatterns;

    public PublicPaths() {
        PathPatternParser parser = PathPatternParser.defaultInstance;
        Stream<String> userAuth = Stream.of("/api/users/auth/**", "/api/users/login");
        Stream<String> apiDocs = ROUTED_SERVICES.stream().flatMap(service -> Stream.of(
                "/api/" + service + "/v3/api-docs/**",
                "/api/" + service + "/swagger-ui/**",
                "/api/" + service + "/swagger-ui.html"));
        this.publicPatterns = Stream.concat(userAuth, apiDocs).map(parser::parse).toList();
    }

    public boolean isPublic(HttpMethod method, String path) {
        if (HttpMethod.OPTIONS.equals(method)) {
            return true;
        }
        PathContainer container = PathContainer.parsePath(path);
        if (hasAmbiguousSegment(container)) {
            return false;
        }
        return publicPatterns.stream().anyMatch(pattern -> pattern.matches(container));
    }

    /**
     * Whether a segment could make the service see another path than the one matched here, e.g.
     * {@code /api/users/auth/%2e%2e/%2e%2e/warehouse/x}: dot segments, empty segments ({@code //}), and segments
     * holding a slash, backslash, semicolon or percent sign once decoded (or matrix parameters). Such a path is never
     * public, so it needs a token like any other.
     */
    private boolean hasAmbiguousSegment(PathContainer container) {
        // PathContainer drops the empty segment of a double slash, so look at the path as sent
        if (container.value().contains("//")) {
            return true;
        }
        return container.elements().stream()
                .filter(PathContainer.PathSegment.class::isInstance)
                .map(PathContainer.PathSegment.class::cast)
                .anyMatch(segment -> isAmbiguous(segment.value(), segment.valueToMatch()));
    }

    private boolean isAmbiguous(String rawSegment, String decodedSegment) {
        return decodedSegment.isEmpty()
                || ".".equals(decodedSegment)
                || "..".equals(decodedSegment)
                || rawSegment.indexOf(';') >= 0
                || AMBIGUOUS_CHARACTERS.matcher(decodedSegment).find();
    }

    /**
     * Service-to-service APIs ({@code /api/<service>/internal/...}) are never exposed through the gateway, however the
     * path is spelled.
     */
    public boolean isInternal(String path) {
        return decodedSegments(path).stream().anyMatch(INTERNAL_SEGMENT::equalsIgnoreCase);
    }

    /** The gateway's own API for processes on this host ({@code /api/internal/...}), however the path is spelled. */
    public boolean isGatewayInternal(String path) {
        List<String> segments = decodedSegments(path);
        return segments.size() >= 2 && API_SEGMENT.equalsIgnoreCase(segments.get(0))
                && INTERNAL_SEGMENT.equalsIgnoreCase(segments.get(1));
    }

    /**
     * Path segments as WebFlux matches them to a handler: percent-decoded, without {@code ;matrix} parameters. A
     * decoded slash or backslash splits a segment too, so no encoding can hide an {@code internal} segment.
     */
    private List<String> decodedSegments(String path) {
        return PathContainer.parsePath(path).elements().stream()
                .filter(PathContainer.PathSegment.class::isInstance)
                .map(element -> ((PathContainer.PathSegment) element).valueToMatch())
                .flatMap(segment -> Arrays.stream(SEGMENT_SEPARATORS.split(segment)))
                .filter(segment -> !segment.isEmpty())
                .toList();
    }
}
