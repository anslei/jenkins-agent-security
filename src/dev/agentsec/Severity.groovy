#!/usr/bin/groovy
package dev.agentsec

/**
 * Severity ordering shared across all scanners.
 * The rank is used both for gating (failOn threshold) and for SARIF level mapping.
 */
class Severity implements Serializable {

    static final String INFO = "info"
    static final String LOW = "low"
    static final String MEDIUM = "medium"
    static final String HIGH = "high"
    static final String CRITICAL = "critical"

    static final List<String> ORDER = [INFO, LOW, MEDIUM, HIGH, CRITICAL]

    /** Numeric rank, higher is worse. Unknown severities are treated as MEDIUM. */
    static int rank(String severity) {
        if (severity == null) {
            return ORDER.indexOf(MEDIUM)
        }
        int idx = ORDER.indexOf(severity.toLowerCase().trim())
        return idx >= 0 ? idx : ORDER.indexOf(MEDIUM)
    }

    /** Normalize an arbitrary scanner label to one of the canonical severities. */
    static String normalize(String raw) {
        if (raw == null) {
            return MEDIUM
        }
        String s = raw.toLowerCase().trim()
        switch (s) {
            case ["critical", "crit", "blocker"]:
                return CRITICAL
            case ["high", "error", "severe"]:
                return HIGH
            case ["medium", "moderate", "warning", "warn"]:
                return MEDIUM
            case ["low", "minor"]:
                return LOW
            case ["info", "informational", "note", "none"]:
                return INFO
            default:
                return ORDER.contains(s) ? s : MEDIUM
        }
    }

    /** SARIF result level for a given severity. */
    static String toSarifLevel(String severity) {
        switch (normalize(severity)) {
            case [CRITICAL, HIGH]:
                return "error"
            case MEDIUM:
                return "warning"
            default:
                return "note"
        }
    }
}
