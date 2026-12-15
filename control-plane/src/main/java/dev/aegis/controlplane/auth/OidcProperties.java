package dev.aegis.controlplane.auth;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Single sign-on with any OpenID Connect provider (Entra ID, Okta, Keycloak, Google Workspace...).
 * The BFF runs the browser flow (authorization code + PKCE); the control plane verifies the ID token
 * itself against the provider's published keys and is the only party that turns it into a session.
 */
@ConfigurationProperties(prefix = "aegis.oidc")
public record OidcProperties(
        boolean enabled,
        String issuer,               // e.g. https://login.microsoftonline.com/<tenant>/v2.0
        String clientId,             // the ID token's audience must contain it
        String usernameClaim,        // default preferred_username, then email, then sub
        String groupsClaim,          // default groups
        List<String> adminGroups,    // IdP groups mapped to ADMIN
        List<String> operatorGroups, // IdP groups mapped to OPERATOR
        String defaultRole,          // role for everyone else: VIEWER, or NONE to refuse them
        String tenant) {             // Aegis tenant SSO users belong to (default: the bootstrap tenant)

    public String usernameClaimOrDefault() {
        return usernameClaim == null || usernameClaim.isBlank() ? "preferred_username" : usernameClaim;
    }

    public String groupsClaimOrDefault() {
        return groupsClaim == null || groupsClaim.isBlank() ? "groups" : groupsClaim;
    }

    public List<String> adminGroupsOrEmpty() {
        return adminGroups == null ? List.of() : adminGroups;
    }

    public List<String> operatorGroupsOrEmpty() {
        return operatorGroups == null ? List.of() : operatorGroups;
    }
}
