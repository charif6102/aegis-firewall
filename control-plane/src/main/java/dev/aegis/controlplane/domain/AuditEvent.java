package dev.aegis.controlplane.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/** Who did what, when, to what, and how it ended. Append-only. */
@Entity
@Table(name = "audit_events")
public class AuditEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Instant ts;

    @Column(nullable = false, length = 64)
    private String actor;

    @Column(nullable = false, length = 64)
    private String tenant;

    @Column(nullable = false, length = 64)
    private String action;

    @Column(length = 200)
    private String target;

    @Column(nullable = false, length = 16)
    private String outcome;

    @Column(length = 4000)
    private String detail;

    protected AuditEvent() {}

    public AuditEvent(String actor, String tenant, String action, String target, String outcome, String detail) {
        this.ts = Instant.now();
        this.actor = actor;
        this.tenant = tenant;
        this.action = action;
        this.target = target;
        this.outcome = outcome;
        this.detail = detail;
    }

    public Long getId() { return id; }
    public Instant getTs() { return ts; }
    public String getActor() { return actor; }
    public String getTenant() { return tenant; }
    public String getAction() { return action; }
    public String getTarget() { return target; }
    public String getOutcome() { return outcome; }
    public String getDetail() { return detail; }
}
