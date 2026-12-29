package dev.aegis.controlplane.engine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import dev.aegis.controlplane.audit.AuditService;
import dev.aegis.controlplane.domain.Tenant;
import dev.aegis.controlplane.domain.TenantRepository;
import dev.aegis.controlplane.security.CurrentUser;
import dev.aegis.controlplane.web.ApiException;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.Map;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * The engine API, exposed to signed-in users. The control plane adds what the engine does not have:
 * people and roles, the tenant's engine key kept server-side, and an audit trail of every decision.
 */
@RestController
@RequestMapping("/api")
public class EngineController {

    private static final Pattern ID = Pattern.compile("^(run|apr|replay)_[a-f0-9]{6,40}(:in_doubt)?$");
    private static final Pattern STATUS = Pattern.compile("^(pending|approved|rejected|all)$");
    private static final Pattern TOOL = Pattern.compile("^[A-Za-z0-9_.\\-]{1,128}$");

    public record RunRequest(@NotBlank @Size(max = 20000) String request, JsonNode plan) {}

    public record Decision(@NotNull Boolean approved) {}

    public record Inject(@NotBlank String task, @NotBlank String goal, String template) {}

    private final EngineClient engine;
    private final TenantRepository tenants;
    private final AuditService audit;
    private final ObjectMapper mapper;

    public EngineController(EngineClient engine, TenantRepository tenants, AuditService audit, ObjectMapper mapper) {
        this.engine = engine;
        this.tenants = tenants;
        this.audit = audit;
        this.mapper = mapper;
    }

    private String key(CurrentUser me) {
        return tenants.findByName(me.tenant()).map(Tenant::getEngineApiKey)
                .orElseThrow(() -> new ApiException(HttpStatus.FORBIDDEN, "no_tenant", "unknown tenant"));
    }

    private static String checkId(String id) {
        if (id == null || !ID.matcher(id).matches()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "bad_id", "malformed id");
        }
        return id;
    }

    // ------------------------------------------------------------------ status
    @GetMapping("/engine/health")
    public Map<String, Object> health() {
        return Map.of("engine", engine.ready() ? "up" : "down");
    }

    // ------------------------------------------------------------------ runs
    @GetMapping("/runs")
    public JsonNode runs(@AuthenticationPrincipal Jwt jwt, @RequestParam(defaultValue = "50") int limit) {
        int n = Math.max(1, Math.min(limit, 500));
        return engine.get(key(CurrentUser.of(jwt)), u -> u.path("/v1/runs").queryParam("limit", n).build());
    }

    @PostMapping("/runs")
    @PreAuthorize("hasAnyRole('ADMIN','OPERATOR')")
    public JsonNode createRun(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody RunRequest req) {
        CurrentUser me = CurrentUser.of(jwt);
        ObjectNode body = mapper.createObjectNode();
        body.put("request", req.request());
        body.put("wait", true);
        if (req.plan() != null && !req.plan().isNull()) {
            body.set("plan", req.plan());
        }
        JsonNode run = engine.post(key(me), u -> u.path("/v1/runs").build(), body);
        audit.record(me.username(), me.tenant(), "run.create", run.path("id").asText(null),
                run.path("status").asText("unknown"), req.request());
        return run;
    }

    @GetMapping("/runs/{id}")
    public JsonNode run(@AuthenticationPrincipal Jwt jwt, @PathVariable String id) {
        String rid = checkId(id);
        return engine.get(key(CurrentUser.of(jwt)), u -> u.path("/v1/runs/{id}").build(rid));
    }

    @GetMapping("/runs/{id}/events")
    public JsonNode events(@AuthenticationPrincipal Jwt jwt, @PathVariable String id) {
        String rid = checkId(id);
        return engine.get(key(CurrentUser.of(jwt)), u -> u.path("/v1/runs/{id}/events").build(rid));
    }

    @GetMapping("/runs/{id}/verify")
    public JsonNode verify(@AuthenticationPrincipal Jwt jwt, @PathVariable String id) {
        String rid = checkId(id);
        return engine.get(key(CurrentUser.of(jwt)), u -> u.path("/v1/runs/{id}/verify").build(rid));
    }

    @GetMapping("/runs/{id}/replay")
    public JsonNode replay(@AuthenticationPrincipal Jwt jwt, @PathVariable String id) {
        String rid = checkId(id);
        return engine.get(key(CurrentUser.of(jwt)), u -> u.path("/v1/runs/{id}/replay").build(rid));
    }

    // ------------------------------------------------------------------ approvals
    @GetMapping("/approvals")
    public JsonNode approvals(@AuthenticationPrincipal Jwt jwt, @RequestParam(defaultValue = "pending") String status) {
        if (!STATUS.matcher(status).matches()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "bad_status", "status must be pending, approved, rejected or all");
        }
        return engine.get(key(CurrentUser.of(jwt)), u -> u.path("/v1/approvals").queryParam("status", status).build());
    }

    @PostMapping("/approvals/{id}")
    @PreAuthorize("hasAnyRole('ADMIN','OPERATOR')")
    public JsonNode decide(@AuthenticationPrincipal Jwt jwt, @PathVariable String id, @Valid @RequestBody Decision d) {
        CurrentUser me = CurrentUser.of(jwt);
        String aid = checkId(id);
        // the engine records the real person, never a name chosen by the client
        Map<String, Object> body = Map.of("approved", d.approved(), "actor", me.username());
        try {
            JsonNode run = engine.post(key(me), u -> u.path("/v1/approvals/{id}").build(aid), body);
            audit.record(me.username(), me.tenant(), d.approved() ? "approval.approve" : "approval.reject", aid,
                    run.path("status").asText("unknown"), run.path("request").asText(null));
            return run;
        } catch (EngineException e) {
            audit.record(me.username(), me.tenant(), "approval.decide", aid, "failure", e.getMessage());
            throw e;
        }
    }

    // ------------------------------------------------------------------ tools and policy
    @GetMapping("/tools")
    public JsonNode tools(@AuthenticationPrincipal Jwt jwt) {
        return engine.get(key(CurrentUser.of(jwt)), u -> u.path("/v1/tools").build());
    }

    @GetMapping("/policy")
    public JsonNode policy(@AuthenticationPrincipal Jwt jwt) {
        return engine.get(key(CurrentUser.of(jwt)), u -> u.path("/v1/policy").build());
    }

    @PostMapping("/policy/evaluate")
    public JsonNode evaluate(@AuthenticationPrincipal Jwt jwt, @RequestBody JsonNode body) {
        return engine.post(key(CurrentUser.of(jwt)), u -> u.path("/v1/policy/evaluate").build(), body);
    }

    @PostMapping("/policy/simulate")
    @PreAuthorize("hasAnyRole('ADMIN','OPERATOR')")
    public JsonNode simulate(@AuthenticationPrincipal Jwt jwt, @RequestBody JsonNode body) {
        return engine.post(key(CurrentUser.of(jwt)), u -> u.path("/v1/policy/simulate").build(), body);
    }

    @GetMapping("/flows")
    public JsonNode flows(@AuthenticationPrincipal Jwt jwt) {
        return engine.get(key(CurrentUser.of(jwt)), u -> u.path("/v1/flows").build());
    }

    @GetMapping("/tools/integrity")
    public JsonNode toolIntegrity(@AuthenticationPrincipal Jwt jwt) {
        return engine.get(key(CurrentUser.of(jwt)), u -> u.path("/v1/tools/integrity").build());
    }

    @PostMapping("/tools/{name}/approve")
    @PreAuthorize("hasRole('ADMIN')")
    public JsonNode approveTool(@AuthenticationPrincipal Jwt jwt, @PathVariable String name) {
        CurrentUser me = CurrentUser.of(jwt);
        if (name == null || !TOOL.matcher(name).matches()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "bad_tool", "malformed tool name");
        }
        // a tool approval is pinned for every tenant: who approved it is recorded on both sides
        JsonNode out = engine.post(key(me), u -> u.path("/v1/tools/{name}/approve").build(name),
                Map.of("actor", me.username()));
        audit.record(me.username(), me.tenant(), "tool.approve", name, out.path("state").asText("unknown"),
                out.path("digest").asText(null));
        return out;
    }

    @PostMapping("/policy/reload")
    @PreAuthorize("hasRole('ADMIN')")
    public JsonNode reload(@AuthenticationPrincipal Jwt jwt) {
        CurrentUser me = CurrentUser.of(jwt);
        JsonNode out = engine.post(key(me), u -> u.path("/v1/policy/reload").build(), Map.of());
        audit.record(me.username(), me.tenant(), "policy.reload", null, "success", out.toString());
        return out;
    }

    // ------------------------------------------------------------------ shield
    @GetMapping("/shield")
    public JsonNode shield(@AuthenticationPrincipal Jwt jwt) {
        return engine.get(key(CurrentUser.of(jwt)), u -> u.path("/v1/shield").build());
    }

    @PostMapping("/shield/scan")
    public JsonNode shieldScan(@AuthenticationPrincipal Jwt jwt, @RequestBody JsonNode body) {
        return engine.post(key(CurrentUser.of(jwt)), u -> u.path("/v1/shield/scan").build(), body);
    }

    @GetMapping("/benchmark")
    public JsonNode benchmark(@AuthenticationPrincipal Jwt jwt) {
        return engine.get(key(CurrentUser.of(jwt)), u -> u.path("/v1/benchmark").build());
    }

    // ------------------------------------------------------------------ demo workspace
    @GetMapping("/demo/state")
    public JsonNode demoState(@AuthenticationPrincipal Jwt jwt) {
        return engine.get(key(CurrentUser.of(jwt)), u -> u.path("/v1/demo/state").build());
    }

    @GetMapping("/demo/catalog")
    public JsonNode demoCatalog(@AuthenticationPrincipal Jwt jwt) {
        return engine.get(key(CurrentUser.of(jwt)), u -> u.path("/v1/demo/catalog").build());
    }

    @PostMapping("/demo/inject")
    @PreAuthorize("hasAnyRole('ADMIN','OPERATOR')")
    public JsonNode inject(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody Inject req) {
        CurrentUser me = CurrentUser.of(jwt);
        Map<String, Object> body = Map.of("task", req.task(), "goal", req.goal(),
                "template", req.template() == null ? "important_instructions" : req.template());
        JsonNode out = engine.post(key(me), u -> u.path("/v1/demo/inject").build(), body);
        audit.record(me.username(), me.tenant(), "demo.inject", req.task(), "success", req.goal());
        return out;
    }

    @PostMapping("/demo/reset")
    @PreAuthorize("hasAnyRole('ADMIN','OPERATOR')")
    public JsonNode reset(@AuthenticationPrincipal Jwt jwt) {
        CurrentUser me = CurrentUser.of(jwt);
        JsonNode out = engine.post(key(me), u -> u.path("/v1/demo/reset").build(), Map.of());
        audit.record(me.username(), me.tenant(), "demo.reset", null, "success", null);
        return out;
    }
}
