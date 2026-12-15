package dev.aegis.controlplane.auth;

import dev.aegis.controlplane.audit.AuditService;
import dev.aegis.controlplane.config.AegisProperties;
import dev.aegis.controlplane.domain.Role;
import dev.aegis.controlplane.domain.Tenant;
import dev.aegis.controlplane.domain.TenantRepository;
import dev.aegis.controlplane.domain.UserAccount;
import dev.aegis.controlplane.domain.UserAccountRepository;
import dev.aegis.controlplane.security.TokenService;
import dev.aegis.controlplane.web.ApiException;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * Exchanges an OpenID Connect ID token for an Aegis session token.
 *
 * <p>Checks: signature against the provider's JWKS (discovered from the issuer), issuer, audience,
 * expiry and not-before (with clock skew), and the nonce the BFF generated for this browser. Then:
 * SSO accounts are created on first sign-in, their role is re-derived from IdP groups on every
 * sign-in (removing someone from a group takes effect at their next login), and a local
 * (password) account is never taken over by an SSO identity with the same name.
 */
@RestController
public class OidcController {

    private static final Logger log = LoggerFactory.getLogger(OidcController.class);

    public record OidcLoginRequest(@NotBlank @Size(max = 20000) String idToken, @NotBlank @Size(max = 200) String nonce) {}

    private final OidcProperties oidc;
    private final AegisProperties props;
    private final UserAccountRepository users;
    private final TenantRepository tenants;
    private final TokenService tokens;
    private final AuditService audit;
    private final PasswordEncoder passwords;
    private volatile NimbusJwtDecoder decoder;

    public OidcController(OidcProperties oidc, AegisProperties props, UserAccountRepository users,
                          TenantRepository tenants, TokenService tokens, AuditService audit,
                          PasswordEncoder passwords) {
        this.oidc = oidc;
        this.props = props;
        this.users = users;
        this.tenants = tenants;
        this.tokens = tokens;
        this.audit = audit;
        this.passwords = passwords;
    }

    /** Built on first use: discovery needs the provider to be reachable, start-up must not. */
    private JwtDecoder decoder() {
        NimbusJwtDecoder d = decoder;
        if (d == null) {
            synchronized (this) {
                if (decoder == null) {
                    NimbusJwtDecoder built = JwtDecoders.fromIssuerLocation(oidc.issuer());
                    OAuth2TokenValidator<Jwt> audience = jwt -> jwt.getAudience() != null
                            && jwt.getAudience().contains(oidc.clientId())
                            ? OAuth2TokenValidatorResult.success()
                            : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "wrong audience", null));
                    built.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                            JwtValidators.createDefaultWithIssuer(oidc.issuer()), audience));
                    decoder = built;
                }
                d = decoder;
            }
        }
        return d;
    }

    @PostMapping("/api/auth/oidc")
    @Transactional
    public AuthController.LoginResponse exchange(@Valid @RequestBody OidcLoginRequest req) {
        if (!oidc.enabled()) {
            throw new ApiException(HttpStatus.NOT_FOUND, "sso_disabled", "single sign-on is not configured");
        }
        Jwt jwt;
        try {
            jwt = decoder().decode(req.idToken());
        } catch (JwtException e) {
            audit.record("-", "-", "auth.sso", null, "failure", e.getMessage());
            throw new ApiException(HttpStatus.UNAUTHORIZED, "invalid_token", "the identity provider's token was rejected");
        }
        if (!req.nonce().equals(jwt.getClaimAsString("nonce"))) {
            audit.record("-", "-", "auth.sso", null, "failure", "nonce mismatch");
            throw new ApiException(HttpStatus.UNAUTHORIZED, "invalid_token", "the identity provider's token was rejected");
        }

        String externalId = oidc.issuer() + "|" + jwt.getSubject();
        String username = firstNonBlank(jwt.getClaimAsString(oidc.usernameClaimOrDefault()),
                jwt.getClaimAsString("email"), jwt.getSubject());
        if (username.length() > 64) {
            username = username.substring(0, 64);
        }
        Role role = roleFor(jwt);
        if (role == null) {
            audit.record(username, "-", "auth.sso", null, "denied", "no mapped group");
            throw new ApiException(HttpStatus.FORBIDDEN, "no_role", "your groups do not grant access to Aegis");
        }

        UserAccount user;
        Optional<UserAccount> linked = users.findByExternalId(externalId);
        if (linked.isPresent()) {
            user = linked.get();
        } else {
            Optional<UserAccount> sameName = users.findByUsername(username);
            if (sameName.isPresent()) {
                // never let an IdP identity take over a local account (or another IdP's account)
                audit.record(username, sameName.get().getTenant().getName(), "auth.sso", null, "denied",
                        "name belongs to a " + sameName.get().getAuthSource() + " account");
                throw new ApiException(HttpStatus.CONFLICT, "account_exists",
                        "an account with this name already exists; ask an administrator");
            }
            Tenant tenant = tenants.findByName(tenantName())
                    .orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "no_tenant", "SSO tenant missing"));
            // an unusable random password: this account can only sign in through the provider
            user = new UserAccount(username, passwords.encode(UUID.randomUUID().toString()), role, tenant);
            user.linkSso(externalId);
            log.info("created SSO account {} ({})", username, role);
        }
        if (!user.isEnabled()) {
            audit.record(user.getUsername(), user.getTenant().getName(), "auth.sso", null, "denied", "disabled");
            throw new ApiException(HttpStatus.FORBIDDEN, "disabled", "this account is disabled");
        }
        user.setRole(role); // the provider's groups are the source of truth
        user = users.save(user);
        TokenService.IssuedToken t = tokens.issue(user);
        audit.record(user.getUsername(), user.getTenant().getName(), "auth.sso", null, "success", role.name());
        return new AuthController.LoginResponse(t.token(), t.expiresAt(),
                new AuthController.UserView(user.getUsername(), user.getRole().name(), user.getTenant().getName()));
    }

    Role roleFor(Jwt jwt) {
        Collection<String> groups = groups(jwt);
        if (groups.stream().anyMatch(oidc.adminGroupsOrEmpty()::contains)) {
            return Role.ADMIN;
        }
        if (groups.stream().anyMatch(oidc.operatorGroupsOrEmpty()::contains)) {
            return Role.OPERATOR;
        }
        String d = oidc.defaultRole() == null ? "VIEWER" : oidc.defaultRole().trim().toUpperCase();
        return d.isEmpty() || d.equals("NONE") ? null : Role.valueOf(d);
    }

    private Collection<String> groups(Jwt jwt) {
        Object raw = jwt.getClaims().get(oidc.groupsClaimOrDefault());
        if (raw instanceof Collection<?> c) {
            return c.stream().map(String::valueOf).toList();
        }
        if (raw instanceof String s && !s.isBlank()) {
            return List.of(s.split("[ ,]+"));
        }
        return List.of();
    }

    private String tenantName() {
        return oidc.tenant() == null || oidc.tenant().isBlank() ? props.bootstrap().tenant() : oidc.tenant();
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return "unknown";
    }
}
