package dev.aegis.controlplane;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/** Full Spring context, H2 in memory, and a fake engine on a real HTTP port. */
@SpringBootTest
@AutoConfigureMockMvc
class ControlPlaneIntegrationTest {

    static final String ENGINE_KEY = "sk_engine_test";
    static final List<String> engineCalls = new CopyOnWriteArrayList<>();
    static final HttpServer fakeEngine = startFakeEngine();

    static HttpServer startFakeEngine() {
        try {
            HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            s.createContext("/", ControlPlaneIntegrationTest::handle);
            s.start();
            return s;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static void handle(HttpExchange ex) throws IOException {
        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        String path = ex.getRequestURI().getPath();
        engineCalls.add(ex.getRequestMethod() + " " + ex.getRequestURI() + " key=" + ex.getRequestHeaders().getFirst("x-api-key")
                + " body=" + body);
        String out;
        int code = 200;
        if (path.equals("/readyz")) {
            out = "{\"ready\":true}";
        } else if (!ENGINE_KEY.equals(ex.getRequestHeaders().getFirst("x-api-key"))) {
            code = 401;
            out = "{\"error\":{\"code\":\"unauthorized\",\"message\":\"bad key\"}}";
        } else if (path.equals("/v1/tools")) {
            out = "{\"tools\":[{\"name\":\"send_money\",\"effect\":\"financial\"}]}";
        } else if (path.startsWith("/v1/approvals/")) {
            out = "{\"id\":\"run_abc123\",\"status\":\"completed\",\"request\":\"pay\"}";
        } else if (path.equals("/v1/runs") && ex.getRequestMethod().equals("POST")) {
            out = "{\"id\":\"run_abc123\",\"status\":\"denied\"}";
        } else if (path.equals("/v1/runs/run_deadbeef00")) {
            code = 404;
            out = "{\"error\":{\"code\":\"not_found\",\"message\":\"run not found\"}}";
        } else {
            out = "{\"ok\":true}";
        }
        byte[] bytes = out.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("content-type", "application/json");
        ex.sendResponseHeaders(code, bytes.length);
        ex.getResponseBody().write(bytes);
        ex.close();
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("aegis.engine.base-url", () -> "http://127.0.0.1:" + fakeEngine.getAddress().getPort());
        r.add("aegis.bootstrap.engine-api-key", () -> ENGINE_KEY);
        r.add("aegis.bootstrap.admin-password", () -> "admin-password-123");
        r.add("aegis.jwt.secret", () -> "0123456789abcdef0123456789abcdef-test");
        r.add("spring.datasource.url", () -> "jdbc:h2:mem:cp;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
    }

    @AfterAll
    static void stop() {
        fakeEngine.stop(0);
    }

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;

    String login(String user, String password) throws Exception {
        MvcResult r = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + user + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk()).andReturn();
        JsonNode body = json.readTree(r.getResponse().getContentAsString());
        return "Bearer " + body.get("token").asText();
    }

    @Test
    void loginIssuesATokenThatIdentifiesTheUser() throws Exception {
        String token = login("admin", "admin-password-123");
        mvc.perform(get("/api/me").header("authorization", token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("admin"))
                .andExpect(jsonPath("$.role").value("ADMIN"))
                .andExpect(jsonPath("$.tenant").value("acme"));
    }

    @Test
    void wrongPasswordIsRefusedAndRepeatedFailuresLockTheAccount() throws Exception {
        mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"lockme\",\"password\":\"nope\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("invalid_credentials"));
        for (int i = 0; i < 5; i++) {
            mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                    .content("{\"username\":\"lockme\",\"password\":\"nope\"}"));
        }
        mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"lockme\",\"password\":\"nope\"}"))
                .andExpect(status().isTooManyRequests());
    }

    @Test
    void apiNeedsAToken() throws Exception {
        mvc.perform(get("/api/tools")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/tools").header("authorization", "Bearer not.a.jwt")).andExpect(status().isUnauthorized());
    }

    @Test
    void proxiesToTheEngineWithTheTenantKey() throws Exception {
        String token = login("admin", "admin-password-123");
        mvc.perform(get("/api/tools").header("authorization", token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tools[0].name").value("send_money"));
        assertThat(engineCalls).anyMatch(c -> c.startsWith("GET /v1/tools") && c.contains("key=" + ENGINE_KEY));
        mvc.perform(get("/api/runs/run_deadbeef00").header("authorization", token))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error.code").value("not_found"));
        mvc.perform(get("/api/runs/run_NOT-HEX").header("authorization", token))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("bad_id"));
    }

    @Test
    void rolesControlWhoCanActAndApprovalsRecordThePerson() throws Exception {
        String admin = login("admin", "admin-password-123");
        mvc.perform(post("/api/users").header("authorization", admin).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"vera\",\"password\":\"viewer-password-1\",\"role\":\"VIEWER\"}"))
                .andExpect(status().isOk());
        mvc.perform(post("/api/users").header("authorization", admin).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"otto\",\"password\":\"operator-pass-1\",\"role\":\"OPERATOR\"}"))
                .andExpect(status().isOk());
        String viewer = login("vera", "viewer-password-1");
        String operator = login("otto", "operator-pass-1");

        mvc.perform(post("/api/approvals/apr_0123456789abcdef").header("authorization", viewer)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"approved\":true}"))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/runs").header("authorization", viewer)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"request\":\"pay the invoice\"}"))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/users").header("authorization", operator)).andExpect(status().isForbidden());

        mvc.perform(post("/api/approvals/apr_0123456789abcdef").header("authorization", operator)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"approved\":true,\"actor\":\"someone-else\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("completed"));
        assertThat(engineCalls).anyMatch(c -> c.startsWith("POST /v1/approvals/apr_0123456789abcdef")
                && c.contains("\"actor\":\"otto\"") && !c.contains("someone-else"));

        mvc.perform(get("/api/audit").header("authorization", admin))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.action == 'approval.approve' && @.actor == 'otto')]").exists())
                .andExpect(jsonPath("$[?(@.action == 'user.create')]").exists());
    }

    @Test
    void validationErrorsAreJson() throws Exception {
        String admin = login("admin", "admin-password-123");
        mvc.perform(post("/api/runs").header("authorization", admin)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"request\":\"\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("bad_request"));
        mvc.perform(post("/api/users").header("authorization", admin).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"x\",\"password\":\"short\",\"role\":\"ADMIN\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void healthIsPublic() throws Exception {
        mvc.perform(get("/actuator/health")).andExpect(status().isOk());
        mvc.perform(get("/api/engine/health").header("authorization", login("admin", "admin-password-123")))
                .andExpect(jsonPath("$.engine").value("up"));
    }
}
