package dev.aegis.controlplane.security;

import org.springframework.security.oauth2.jwt.Jwt;

/** The caller, read from the verified JWT. */
public record CurrentUser(String username, String tenant, String role) {

    public static CurrentUser of(Jwt jwt) {
        Object roles = jwt.getClaims().get("roles");
        String role = roles instanceof java.util.List<?> list && !list.isEmpty() ? String.valueOf(list.get(0)) : "VIEWER";
        return new CurrentUser(jwt.getSubject(), jwt.getClaimAsString("tenant"), role);
    }
}
