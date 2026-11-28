package dev.aegis.controlplane.audit;

import dev.aegis.controlplane.domain.AuditEvent;
import dev.aegis.controlplane.domain.AuditEventRepository;
import java.util.List;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

@Service
public class AuditService {

    private final AuditEventRepository repo;

    public AuditService(AuditEventRepository repo) {
        this.repo = repo;
    }

    public void record(String actor, String tenant, String action, String target, String outcome, String detail) {
        String d = detail == null ? null : (detail.length() > 3900 ? detail.substring(0, 3900) + "..." : detail);
        repo.save(new AuditEvent(actor, tenant == null ? "-" : tenant, action, target, outcome, d));
    }

    public List<AuditEvent> recent(String tenant, int limit) {
        return repo.findByTenantOrderByTsDescIdDesc(tenant, PageRequest.of(0, Math.max(1, Math.min(limit, 500))));
    }
}
