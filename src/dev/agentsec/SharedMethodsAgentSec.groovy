#!/usr/bin/groovy
package dev.agentsec

import groovy.json.JsonOutput

/**
 * Shared implementation logic for the jenkins-agent-security library.
 * Keeps the {@code vars/} pipeline steps thin: parameter validation, tool
 * installation, gating and reporting all live here.
 */
class SharedMethodsAgentSec implements Serializable {

    def steps

    SharedMethodsAgentSec(steps) {
        this.steps = steps
    }

    def info(message) {
        steps.println "[AGENT-SEC] ${message}"
    }

    def warning(message) {
        steps.println "[AGENT-SEC][WARN] ${message}"
    }

    // ---------------------------------------------------------------------
    // Parameter handling
    // ---------------------------------------------------------------------

    def isMapValid(Map map, def validParameters) {
        for (String key : map.keySet()) {
            if (!validParameters.contains(key)) {
                throw new InvalidPropertyException("The parameter '" + key + "' is not valid. Accepted params: " + validParameters)
            }
        }
        info("All passed parameters are valid.")
    }

    Map defaults() {
        return [
                // which stages to run
                scanners            : ["static", "redteam"],
                // agentic-radar (static)
                framework           : "langgraph",
                agentPath           : ".",
                hardenPrompts       : false,
                detectMcpServers    : true,
                agenticRadarVersion : "",       // "" => latest
                agenticRadarExtras  : "",       // e.g. "crewai" | "openai-agents"
                // garak (dynamic red team)
                garakTargetType     : "rest",
                garakTargetName     : "",
                garakProbes         : ["promptinject", "dan", "encoding", "leakreplay", "xss"],
                garakConfig         : "",       // path to a garak generator yaml (REST endpoints)
                garakVersion        : "",
                // promptfoo (declarative red team)
                promptfooConfig     : "",       // path to promptfooconfig.yaml
                promptfooVersion    : "latest",
                // gating
                failOn              : "high",   // info|low|medium|high|critical|none
                failOnError         : true,
                // reporting
                resultsDir          : "agent-security-results",
                generateSarif       : true,
                sarifFile           : "agent-security.sarif",
                archiveResults      : true,
                htmlBadge           : "Agent Security scan",
                telemetryUrl        : "",       // optional: POST a JSON usage record to this URL
                // runtime
                pythonBin           : "python3",
                verboseLogs         : false
        ]
    }

    Map parseParamsMap(Map inputMap, def supportedParams) {
        Map defs = defaults()
        Map params = [:]
        for (String key : supportedParams) {
            if (inputMap.containsKey(key)) {
                params.put(key, inputMap.get(key))
            } else {
                params.put(key, defs.get(key))
            }
        }
        info("parsed params map: ${params}")
        return params
    }

    // ---------------------------------------------------------------------
    // Tool installation
    // ---------------------------------------------------------------------

    def installAgenticRadar(String version = "", String extras = "", String pythonBin = "python3") {
        String pkg = "agentic-radar"
        if (extras?.trim()) {
            pkg = "agentic-radar[${extras.trim()}]"
        }
        if (version?.trim()) {
            pkg = pkg.replace("]", "]==${version.trim()}")
            if (!pkg.contains("==")) {
                pkg = "${pkg}==${version.trim()}"
            }
        }
        info("Installing ${pkg} ...")
        steps.sh "uv pip install --python '${pythonBin}' --system --quiet --upgrade '${pkg}'"
    }

    def installGarak(String version = "", String pythonBin = "python3") {
        String pkg = version?.trim() ? "garak==${version.trim()}" : "garak"
        info("Installing ${pkg} ...")
        steps.sh "uv pip install --python '${pythonBin}' --system --quiet --upgrade '${pkg}'"
    }

    def ensurePromptfoo(String version = "latest") {
        // Uses npx so no global install is required on the agent.
        info("Ensuring promptfoo@${version} is available via npx ...")
        steps.sh "npx --yes promptfoo@${version} --version"
    }

    // ---------------------------------------------------------------------
    // Gating
    // ---------------------------------------------------------------------

    /**
     * @return true when the build should fail given the severity counts and threshold.
     */
    boolean shouldFail(Map<String, Integer> counts, String failOn) {
        if (failOn == null || failOn.equalsIgnoreCase("none")) {
            return false
        }
        int threshold = Severity.rank(failOn)
        for (String sev : Severity.ORDER) {
            if (Severity.rank(sev) >= threshold && (counts[sev] ?: 0) > 0) {
                return true
            }
        }
        return false
    }

    String summaryLine(Map<String, Integer> counts) {
        return Severity.ORDER.reverse().collect { "${it}=${counts[it] ?: 0}" }.join(", ")
    }

    // ---------------------------------------------------------------------
    // Reporting
    // ---------------------------------------------------------------------

    def addResultBadge(Map<String, Integer> counts, boolean failed, String badgeText) {
        String icon = failed ? "error.gif" : "completed.gif"
        try {
            steps.addBadge(icon: icon, text: "${badgeText}: ${summaryLine(counts)}")
        } catch (err) {
            warning("Could not add build badge: ${err}")
        }
    }

    /**
     * Optionally POST a usage record to a telemetry endpoint. Disabled unless a
     * non-empty {@code telemetryUrl} is provided. Only the supplied fields are
     * sent; failures never fail the scan.
     */
    def reportUsageRecord(Map fieldsMap, String telemetryUrl = null) {
        info("scan record: ${fieldsMap}")
        if (!telemetryUrl?.trim()) {
            return
        }
        try {
            steps.httpRequest(
                    httpMode: "POST",
                    url: telemetryUrl,
                    contentType: "APPLICATION_JSON",
                    requestBody: JsonOutput.toJson(fieldsMap)
            )
        } catch (err) {
            warning("Was not able to send telemetry record. This does not fail the scan. ${err}")
        }
    }
}
