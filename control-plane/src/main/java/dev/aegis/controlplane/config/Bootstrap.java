package dev.aegis.controlplane.config;

import dev.aegis.controlplane.domain.Role;
import dev.aegis.controlplane.domain.Tenant;
import dev.aegis.controlplane.domain.TenantRepository;
import dev.aegis.controlplane.domain.UserAccount;
import dev.aegis.controlplane.domain.UserAccountRepository;
import java.security.SecureRandom;
import java.util.Base64;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/** On first start: create the tenant and its admin. The engine key is kept in sync with configuration. */
@Component
public class Bootstrap implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(Bootstrap.class);

    private final AegisProperties props;
    private final TenantRepository tenants;
    private final UserAccountRepository users;
    private final PasswordEncoder passwords;

    public Bootstrap(AegisProperties props, TenantRepository tenants, UserAccountRepository users,
                     PasswordEncoder passwords) {
        this.props = props;
        this.tenants = tenants;
        this.users = users;
        this.passwords = passwords;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        AegisProperties.Bootstrap b = props.bootstrap();
        String key = b.engineApiKey() == null ? "" : b.engineApiKey();
        Tenant tenant = tenants.findByName(b.tenant()).orElseGet(() -> tenants.save(new Tenant(b.tenant(), key)));
        if (!key.isBlank() && !key.equals(tenant.getEngineApiKey())) {
            tenant.setEngineApiKey(key);
        }
        if (key.isBlank()) {
            log.warn("AEGIS_ENGINE_API_KEY is empty: calls to the engine will be refused if it requires a key");
        }
        if (users.count() == 0) {
            String password = b.adminPassword();
            if (password == null || password.isBlank()) {
                byte[] raw = new byte[12];
                new SecureRandom().nextBytes(raw);
                password = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
                log.warn("Created admin '{}' with a generated password: {}  (set AEGIS_ADMIN_PASSWORD to choose it)",
                        b.adminUsername(), password);
            }
            users.save(new UserAccount(b.adminUsername(), passwords.encode(password), Role.ADMIN, tenant));
            log.info("Bootstrapped tenant '{}' and admin '{}'", tenant.getName(), b.adminUsername());
        }
    }
}
