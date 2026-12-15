package dev.aegis.controlplane.domain;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserAccountRepository extends JpaRepository<UserAccount, Long> {
    Optional<UserAccount> findByUsername(String username);
    Optional<UserAccount> findByExternalId(String externalId);

    boolean existsByUsername(String username);

    List<UserAccount> findByTenantOrderByUsernameAsc(Tenant tenant);
}
