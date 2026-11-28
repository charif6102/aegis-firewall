package dev.aegis.controlplane.audit;

import dev.aegis.controlplane.domain.AuditEvent;
import dev.aegis.controlplane.security.CurrentUser;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AuditController {

    private final AuditService audit;

    public AuditController(AuditService audit) {
        this.audit = audit;
    }

    @GetMapping("/api/audit")
    @PreAuthorize("hasRole('ADMIN')")
    public List<AuditEvent> list(@AuthenticationPrincipal Jwt jwt, @RequestParam(defaultValue = "100") int limit) {
        return audit.recent(CurrentUser.of(jwt).tenant(), limit);
    }
}
