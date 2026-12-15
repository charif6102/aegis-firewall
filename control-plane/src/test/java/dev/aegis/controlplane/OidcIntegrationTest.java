package dev.aegis.controlplane;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;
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
import org.springframework.test.web.servlet.ResultActions;

/** Single sign-on against a fake OpenID provider that publishes discovery and a JWKS on a real port. */
@SpringBootTest
@AutoConfigureMockMvc
class OidcIntegrationTest {

    static final String CLIENT = "aegis-console";
    static final RSAKey KEY = generate("idp-key");
    static final RSAKey ROGUE = generate("idp-key"); // same key id, different key: a forger
    static final HttpServer idp = startIdp();

    static RSAKey generate(String kid) {
        try {
            return new RSAKeyGenerator(2048).keyID(kid).generate();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    static String issuer() {
        return "http://127.0.0.1:" + idp.getAddress().getPort();
    }

    static HttpServer startIdp() {
        try {
            HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            s.createContext("/.well-known/openid-configuration", ex -> reply(ex, """
                    {"issuer":"%1$s","jwks_uri":"%1$s/jwks","authorization_endpoint":"%1$s/authorize",
                     "token_endpoint":"%1$s/token","subject_types_supported":["public"],
                     "response_types_supported":["code"],"id_token_signing_alg_values_supported":["RS256"]}
                    """.formatted(issuer())));
            s.createContext("/jwks", ex -> reply(ex, new JWKSet(KEY.toPublicJWK()).toString()));
            s.start();
            return s;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static void reply(HttpExchange ex, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("content-type", "application/json");
        ex.sendResponseHeaders(200, b.length);
        ex.getResponseBody().write(b);
        ex.close();
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("aegis.engine.base-url", () -> "http://127.0.0.1:9");
        r.add("aegis.bootstrap.engine-api-key", () -> "sk_unused");
        r.add("aegis.bootstrap.admin-password", () -> "admin-password-123");
        r.add("aegis.jwt.secret", () -> "0123456789abcdef0123456789abcdef-test");
        r.add("spring.datasource.url", () -> "jdbc:h2:mem:cp_oidc;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        r.add("aegis.oidc.enabled", () -> "true");
        r.add("aegis.oidc.issuer", OidcIntegrationTest::issuer);
        r.add("aegis.oidc.client-id", () -> CLIENT);
        r.add("aegis.oidc.admin-groups", () -> "aegis-admins");
        r.add("aegis.oidc.operator-groups", () -> "aegis-operators");
        r.add("aegis.oidc.default-role", () -> "NONE");
    }

    @AfterAll
    static void stop() {
        idp.stop(0);
    }

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;

    static String token(RSAKey signer, String sub, String name, List<String> groups, String audience,
                        String nonce, Instant expires) throws JOSEException {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuer()).subject(sub).audience(audience)
                .issueTime(Date.from(Instant.now().minusSeconds(5))).expirationTime(Date.from(expires))
                .claim("nonce", nonce).claim("preferred_username", name).claim("groups", groups)
                .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signer.getKeyID()).build(), claims);
        jwt.sign(new RSASSASigner(signer));
        return jwt.serialize();
    }

    static String good(String sub, String name, List<String> groups) throws JOSEException {
        return token(KEY, sub, name, groups, CLIENT, "n-123", Instant.now().plusSeconds(300));
    }

    ResultActions exchange(String idToken, String nonce) throws Exception {
        return mvc.perform(post("/api/auth/oidc").contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(java.util.Map.of("idToken", idToken, "nonce", nonce))));
    }

    @Test
    void validTokenCreatesTheAccountWithTheMappedRoleAndAWorkingSession() throws Exception {
        MvcResult r = exchange(good("sub-alice", "alice@corp.example", List.of("aegis-admins")), "n-123")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.user.username").value("alice@corp.example"))
                .andExpect(jsonPath("$.user.role").value("ADMIN"))
                .andReturn();
        JsonNode body = json.readTree(r.getResponse().getContentAsString());
        mvc.perform(get("/api/me").header("authorization", "Bearer " + body.get("token").asText()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("ADMIN"));
    }

    @Test
    void roleFollowsTheProviderGroupsAtEverySignIn() throws Exception {
        exchange(good("sub-bob", "bob", List.of("aegis-admins")), "n-123").andExpect(jsonPath("$.user.role").value("ADMIN"));
        exchange(good("sub-bob", "bob", List.of("aegis-operators")), "n-123")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.user.role").value("OPERATOR"));
        exchange(good("sub-bob", "bob", List.of("marketing")), "n-123").andExpect(status().isForbidden());
    }

    @Test
    void wrongNonceIsRejected() throws Exception {
        exchange(good("sub-carol", "carol", List.of("aegis-admins")), "another-nonce").andExpect(status().isUnauthorized());
    }

    @Test
    void wrongAudienceIsRejected() throws Exception {
        String t = token(KEY, "sub-dan", "dan", List.of("aegis-admins"), "some-other-app", "n-123", Instant.now().plusSeconds(300));
        exchange(t, "n-123").andExpect(status().isUnauthorized());
    }

    @Test
    void forgedSignatureIsRejected() throws Exception {
        String t = token(ROGUE, "sub-eve", "eve", List.of("aegis-admins"), CLIENT, "n-123", Instant.now().plusSeconds(300));
        exchange(t, "n-123").andExpect(status().isUnauthorized());
    }

    @Test
    void expiredTokenIsRejected() throws Exception {
        String t = token(KEY, "sub-fay", "fay", List.of("aegis-admins"), CLIENT, "n-123", Instant.now().minusSeconds(600));
        exchange(t, "n-123").andExpect(status().isUnauthorized());
    }

    @Test
    void aProviderIdentityCannotTakeOverTheLocalAdmin() throws Exception {
        exchange(good("sub-mallory", "admin", List.of("aegis-admins")), "n-123")
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error.code").value("account_exists"));
        // the local admin still signs in with its password
        mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"admin\",\"password\":\"admin-password-123\"}"))
                .andExpect(status().isOk());
    }

    @Test
    void usersWithoutAMappedGroupAreRefused() throws Exception {
        exchange(good("sub-gus", "gus", List.of()), "n-123")
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("no_role"));
    }
}
