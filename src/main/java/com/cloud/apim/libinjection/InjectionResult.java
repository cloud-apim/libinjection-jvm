package com.cloud.apim.libinjection;

/**
 * Result of a detection, port of the {@code injection_result_t} enum introduced
 * by libinjection 4.0.0.
 */
public enum InjectionResult {

    /**
     * No injection detected (benign input).
     */
    FALSE(0),

    /**
     * Injection detected.
     */
    TRUE(1),

    /**
     * The parser reached an invalid state: the input has not been fully analyzed
     * and must not be considered as benign.
     */
    ERROR(-1);

    private final int code;

    InjectionResult(int code) {
        this.code = code;
    }

    /**
     * Returns the numeric value used by the C library.
     *
     * @return 0 for {@link #FALSE}, 1 for {@link #TRUE}, -1 for {@link #ERROR}
     */
    public int code() {
        return code;
    }

    /**
     * Fail-safe reading of the result, as recommended by the libinjection 4.0
     * migration guide: a parser error is handled like a detection.
     *
     * @return {@code true} for {@link #TRUE} and {@link #ERROR}
     */
    public boolean isSuspicious() {
        return this != FALSE;
    }

    /**
     * Converts a boolean detection to a result.
     *
     * @param detected whether an injection was detected
     * @return {@link #TRUE} or {@link #FALSE}
     */
    public static InjectionResult of(boolean detected) {
        return detected ? TRUE : FALSE;
    }
}
