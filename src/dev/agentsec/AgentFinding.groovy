#!/usr/bin/groovy
package dev.agentsec

/**
 * Normalized representation of a single security finding, independent of the
 * tool that produced it (agentic-radar, garak, promptfoo, ...).
 */
class AgentFinding implements Serializable {

    /** Source scanner: "agentic-radar" | "garak" | "promptfoo". */
    String scanner
    /** Stable rule / probe / plugin identifier from the scanner. */
    String ruleId
    /** Short human readable title. */
    String title
    /** One of Severity.ORDER. */
    String severity
    /** Free-form details (offending prompt, tool, response, ...). */
    String description
    /** OWASP LLM / Agentic mapping when known, e.g. "LLM01:2025". */
    String owasp

    AgentFinding() {}

    AgentFinding(Map map) {
        this.scanner = map.scanner
        this.ruleId = map.ruleId ?: "unknown"
        this.title = map.title ?: this.ruleId
        this.severity = Severity.normalize(map.severity as String)
        this.description = map.description ?: ""
        this.owasp = map.owasp ?: ""
    }

    Map toMap() {
        return [
                scanner    : scanner,
                ruleId     : ruleId,
                title      : title,
                severity   : severity,
                description: description,
                owasp      : owasp
        ]
    }

    @Override
    String toString() {
        return "[${scanner}] ${severity.toUpperCase()} ${ruleId} - ${title}"
    }
}
