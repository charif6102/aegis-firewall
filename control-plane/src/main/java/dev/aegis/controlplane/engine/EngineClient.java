package dev.aegis.controlplane.engine;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import dev.aegis.controlplane.config.AegisProperties;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.function.Function;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriBuilder;

/** HTTP client for the Python engine. Every call carries the caller's tenant API key. */
@Component
public class EngineClient {

    private final RestClient http;
    private final ObjectMapper mapper;

    public EngineClient(RestClient.Builder builder, AegisProperties props, ObjectMapper mapper) {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(5));
        factory.setReadTimeout(props.engine().timeout());
        this.http = builder.baseUrl(props.engine().baseUrl()).requestFactory(factory).build();
        this.mapper = mapper;
    }

    public JsonNode get(String apiKey, Function<UriBuilder, URI> uri) {
        return call(HttpMethod.GET, apiKey, uri, null);
    }

    public JsonNode post(String apiKey, Function<UriBuilder, URI> uri, Object body) {
        return call(HttpMethod.POST, apiKey, uri, body);
    }

    /** Engine readiness, without a key. */
    public boolean ready() {
        try {
            JsonNode r = http.get().uri("/readyz").retrieve().body(JsonNode.class);
            return r != null && r.path("ready").asBoolean(false);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private JsonNode call(HttpMethod method, String apiKey, Function<UriBuilder, URI> uri, Object body) {
        RestClient.RequestBodySpec spec = http.method(method).uri(uri).header("x-api-key", apiKey);
        if (body != null) {
            spec = spec.contentType(MediaType.APPLICATION_JSON).body(body);
        }
        JsonNode out = spec.retrieve()
                .onStatus(s -> s.isError(), (req, res) -> {
                    throw toException(res);
                })
                .body(JsonNode.class);
        return out == null ? mapper.createObjectNode() : out;
    }

    private EngineException toException(ClientHttpResponse res) throws IOException {
        int status = res.getStatusCode().value();
        String raw = new String(res.getBody().readAllBytes(), StandardCharsets.UTF_8);
        String code = "engine_error";
        String message = "engine returned HTTP " + status;
        try {
            JsonNode err = mapper.readTree(raw).path("error");
            if (err.hasNonNull("code")) {
                code = err.get("code").asString();
            }
            if (err.hasNonNull("message")) {
                message = err.get("message").asString();
            }
        } catch (JacksonException ignored) {
            // not JSON: keep the generic message
        }
        return new EngineException(status, code, message);
    }
}
