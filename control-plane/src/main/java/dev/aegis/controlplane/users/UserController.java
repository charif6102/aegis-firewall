package dev.aegis.controlplane.users;

import dev.aegis.controlplane.audit.AuditService;
import dev.aegis.controlplane.domain.Role;
import dev.aegis.controlplane.domain.Tenant;
import dev.aegis.controlplane.domain.TenantRepository;
import dev.aegis.controlplane.domain.UserAccount;
import dev.aegis.controlplane.domain.UserAccountRepository;
import dev.aegis.controlplane.security.CurrentUser;
import dev.aegis.controlplane.web.ApiException;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/** Admins manage the users of their own tenant. */
@RestController
@PreAuthorize("hasRole('ADMIN')")
public class UserController {

    public record UserDto(Long id, String username, String role, boolean enabled, Instant createdAt) {
        static UserDto of(UserAccount u) {
            return new UserDto(u.getId(), u.getUsername(), u.getRole().name(), u.isEnabled(), u.getCreatedAt());
        }
    }

    public record CreateUser(
            @NotBlank @Size(min = 3, max = 64) @Pattern(regexp = "^[a-zA-Z0-9._-]+$") String username,
            @NotBlank @Size(min = 10, max = 200) String password,
            @NotNull Role role) {}

    public record UpdateUser(Role role, Boolean enabled) {}

    private final UserAccountRepository users;
    private final TenantRepository tenants;
    private final PasswordEncoder passwords;
    private final AuditService audit;

    public UserController(UserAccountRepository users, TenantRepository tenants, PasswordEncoder passwords,
                          AuditService audit) {
        this.users = users;
        this.tenants = tenants;
        this.passwords = passwords;
        this.audit = audit;
    }

    private Tenant tenantOf(CurrentUser me) {
        return tenants.findByName(me.tenant())
                .orElseThrow(() -> new ApiException(HttpStatus.FORBIDDEN, "no_tenant", "unknown tenant"));
    }

    @GetMapping("/api/users")
    public List<UserDto> list(@AuthenticationPrincipal Jwt jwt) {
        return users.findByTenantOrderByUsernameAsc(tenantOf(CurrentUser.of(jwt))).stream().map(UserDto::of).toList();
    }

    @PostMapping("/api/users")
    @Transactional
    public UserDto create(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody CreateUser req) {
        CurrentUser me = CurrentUser.of(jwt);
        if (users.existsByUsername(req.username())) {
            throw new ApiException(HttpStatus.CONFLICT, "exists", "that username is taken");
        }
        UserAccount u = users.save(new UserAccount(req.username(), passwords.encode(req.password()), req.role(),
                tenantOf(me)));
        audit.record(me.username(), me.tenant(), "user.create", u.getUsername(), "success", "role=" + u.getRole());
        return UserDto.of(u);
    }

    @PatchMapping("/api/users/{id}")
    @Transactional
    public UserDto update(@AuthenticationPrincipal Jwt jwt, @PathVariable Long id, @RequestBody UpdateUser req) {
        CurrentUser me = CurrentUser.of(jwt);
        UserAccount u = users.findById(id)
                .filter(x -> x.getTenant().getName().equals(me.tenant()))
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "not_found", "user not found"));
        if (u.getUsername().equals(me.username())) {
            throw new ApiException(HttpStatus.CONFLICT, "self", "you cannot change your own role or access");
        }
        if (req.role() != null) {
            u.setRole(req.role());
        }
        if (req.enabled() != null) {
            u.setEnabled(req.enabled());
        }
        audit.record(me.username(), me.tenant(), "user.update", u.getUsername(), "success",
                "role=" + u.getRole() + " enabled=" + u.isEnabled());
        return UserDto.of(u);
    }
}
