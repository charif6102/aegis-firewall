package dev.aegis.controlplane.web;

import dev.aegis.controlplane.engine.EngineException;
import java.util.Map;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.client.ResourceAccessException;

/** Every error leaves as {"error": {"code", "message"}}, the same shape as the engine's. */
@RestControllerAdvice
public class ApiExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(ApiExceptionHandler.class);

    static ResponseEntity<Map<String, Object>> body(HttpStatus status, String code, String message) {
        return ResponseEntity.status(status).body(Map.of("error", Map.of("code", code, "message", message)));
    }

    @ExceptionHandler(ApiException.class)
    ResponseEntity<Map<String, Object>> api(ApiException e) {
        return body(e.getStatus(), e.getCode(), e.getMessage());
    }

    @ExceptionHandler(EngineException.class)
    ResponseEntity<Map<String, Object>> engine(EngineException e) {
        if (e.getStatus() == 401 || e.getStatus() == 403) {
            // the tenant's engine key is wrong: a server-side problem, not the user's session
            log.error("engine refused the tenant key: {}", e.getMessage());
            return body(HttpStatus.BAD_GATEWAY, "engine_auth_failed", "the control plane could not authenticate to the engine");
        }
        HttpStatus status = HttpStatus.resolve(e.getStatus());
        return body(status == null ? HttpStatus.BAD_GATEWAY : status, e.getCode(), e.getMessage());
    }

    @ExceptionHandler(ResourceAccessException.class)
    ResponseEntity<Map<String, Object>> unreachable(ResourceAccessException e) {
        log.warn("engine unreachable: {}", e.getMessage());
        return body(HttpStatus.BAD_GATEWAY, "engine_unavailable", "the Aegis engine is not reachable");
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    ResponseEntity<Map<String, Object>> invalid(MethodArgumentNotValidException e) {
        String msg = e.getBindingResult().getFieldErrors().stream()
                .map(f -> f.getField() + ": " + f.getDefaultMessage())
                .collect(Collectors.joining("; "));
        return body(HttpStatus.BAD_REQUEST, "bad_request", msg);
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    ResponseEntity<Map<String, Object>> unreadable(HttpMessageNotReadableException e) {
        return body(HttpStatus.BAD_REQUEST, "bad_request", "request body is not valid JSON");
    }

    @ExceptionHandler(AccessDeniedException.class)
    ResponseEntity<Map<String, Object>> denied(AccessDeniedException e) {
        return body(HttpStatus.FORBIDDEN, "forbidden", "your role does not allow this action");
    }
}
