package dev.aegis.controlplane.auth;

import dev.aegis.controlplane.audit.AuditService;
import dev.aegis.controlplane.domain.UserAccount;
import dev.aegis.controlplane.domain.UserAccountRepository;
import dev.aegis.controlplane.security.CurrentUser;
import dev.aegis.controlplane.security.TokenService;
import dev.aegis.controlplane.web.ApiException;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.Optional;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AuthController {

    public record LoginRequest(@NotBlank @Size(max = 64) String username, @NotBlank @Size(max = 200) String password) {}

    public record UserView(String username, String role, String tenant) {}

    public record LoginResponse(String token, Instant expiresAt, UserView user) {}

    private final UserAccountRepository users;
    private final PasswordEncoder passwords;
    private final TokenService tokens;
    private final LoginThrottle throttle;
    private final AuditService audit;
    private final String dummyHash;

    public AuthController(UserAccountRepository users, PasswordEncoder passwords, TokenService tokens,
                          LoginThrottle throttle, AuditService audit) {
        this.users = users;
        this.passwords = passwords;
        this.tokens = tokens;
        this.throttle = throttle;
        this.audit = audit;
        this.dummyHash = passwords.encode(java.util.UUID.randomUUID().toString());
    }

    @PostMapping("/api/auth/login")
    public LoginResponse login(@Valid @RequestBody LoginRequest req) {
        if (throttle.locked(req.username())) {
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "locked", "too many failed logins; try again in 5 minutes");
        }
        Optional<UserAccount> found = users.findByUsername(req.username());
        // compare against a dummy hash when the user does not exist, so timing does not reveal valid names
        String hash = found.map(UserAccount::getPasswordHash)
                .orElse(dummyHash);
        boolean ok = passwords.matches(req.password(), hash) && found.isPresent() && found.get().isEnabled()
                && "local".equals(found.get().getAuthSource()); // SSO accounts never sign in with a password
        if (!ok) {
            throttle.failed(req.username());
            audit.record(req.username(), found.map(u -> u.getTenant().getName()).orElse("-"), "auth.login", null,
                    "failure", null);
            throw new ApiException(HttpStatus.UNAUTHORIZED, "invalid_credentials", "wrong username or password");
        }
        UserAccount user = found.get();
        throttle.succeeded(req.username());
        TokenService.IssuedToken t = tokens.issue(user);
        audit.record(user.getUsername(), user.getTenant().getName(), "auth.login", null, "success", null);
        return new LoginResponse(t.token(), t.expiresAt(),
                new UserView(user.getUsername(), user.getRole().name(), user.getTenant().getName()));
    }

    @GetMapping("/api/me")
    public UserView me(@AuthenticationPrincipal Jwt jwt) {
        CurrentUser me = CurrentUser.of(jwt);
        return new UserView(me.username(), me.role(), me.tenant());
    }
}
