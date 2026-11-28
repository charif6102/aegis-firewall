package dev.aegis.controlplane.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/** A customer. Its engine API key never leaves the control plane. */
@Entity
@Table(name = "tenants")
public class Tenant {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 64)
    private String name;

    @Column(name = "engine_api_key", nullable = false, length = 200)
    private String engineApiKey;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected Tenant() {}

    public Tenant(String name, String engineApiKey) {
        this.name = name;
        this.engineApiKey = engineApiKey;
        this.createdAt = Instant.now();
    }

    public Long getId() { return id; }
    public String getName() { return name; }
    public String getEngineApiKey() { return engineApiKey; }
    public Instant getCreatedAt() { return createdAt; }
    public void setEngineApiKey(String engineApiKey) { this.engineApiKey = engineApiKey; }
}
