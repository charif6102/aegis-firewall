package dev.aegis.controlplane.engine;

/** The engine answered with an error; its status and code are passed through to the caller. */
public class EngineException extends RuntimeException {

    private final int status;
    private final String code;

    public EngineException(int status, String code, String message) {
        super(message);
        this.status = status;
        this.code = code;
    }

    public int getStatus() { return status; }
    public String getCode() { return code; }
}
