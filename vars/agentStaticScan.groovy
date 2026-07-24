#!/usr/bin/env groovy
import dev.agentsec.SharedMethodsAgentSec
import dev.agentsec.ReportNormalizer
import dev.agentsec.AgentFinding
import dev.agentsec.AgentSecException

import groovy.transform.Field

@Field VALID_PARAMETERS = ["framework", "agentPath", "hardenPrompts", "detectMcpServers",
                           "agenticRadarVersion", "agenticRadarExtras", "resultsDir", "pythonBin",
                           "failOnError", "verboseLogs"]

@Field
def sharedMethods = new SharedMethodsAgentSec(this)

/**
 * Static analysis of an agentic workflow using SplxAI agentic-radar.
 * Produces an HTML report (always) and, when available, a JSON report that is
 * normalized into findings. Returns a List<AgentFinding>.
 */
List<AgentFinding> call(Map map = [:]) {
    sharedMethods.isMapValid(map, VALID_PARAMETERS)
    Map params = sharedMethods.parseParamsMap(map, VALID_PARAMETERS)

    List<AgentFinding> findings = []
    try {
        sh "mkdir -p ${params.resultsDir}"
        sharedMethods.installAgenticRadar(params.agenticRadarVersion, params.agenticRadarExtras, params.pythonBin)

        String htmlReport = "${params.resultsDir}/agentic-radar-report.html"
        String jsonReport = "${params.resultsDir}/agentic-radar-report.json"
        String hardenFlag = params.hardenPrompts ? "--harden-prompts" : ""

        sharedMethods.info("Running agentic-radar static scan (framework=${params.framework}) ...")
        sh "agentic-radar scan ${params.framework} -i '${params.agentPath}' ${hardenFlag} -o '${htmlReport}'"

        if (fileExists(jsonReport)) {
            findings = ReportNormalizer.parseAgenticRadar(readFile(file: jsonReport))
        }
        sharedMethods.info("agentic-radar produced ${findings.size()} finding(s). HTML report: ${htmlReport}")
    } catch (err) {
        if (params.failOnError) {
            throw new AgentSecException("agentic-radar static scan failed.\n${err}")
        }
        sharedMethods.warning("agentic-radar static scan failed (failOnError=false): ${err}")
    }
    return findings
}
