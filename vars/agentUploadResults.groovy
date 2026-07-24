#!/usr/bin/env groovy
import dev.agentsec.SharedMethodsAgentSec
import dev.agentsec.ReportNormalizer
import dev.agentsec.AgentFinding

import groovy.json.JsonOutput
import groovy.transform.Field

@Field VALID_PARAMETERS = ["resultsDir", "generateSarif", "sarifFile", "archiveResults", "htmlBadge", "failed"]

@Field
def sharedMethods = new SharedMethodsAgentSec(this)

/**
 * Persist and publish aggregated findings: writes a JSON summary and (optionally)
 * a SARIF file, archives the results directory and adds a Jenkins build badge.
 */
def call(List<AgentFinding> findings, Map map = [:]) {
    sharedMethods.isMapValid(map, VALID_PARAMETERS)
    Map params = sharedMethods.parseParamsMap(map, VALID_PARAMETERS)

    List<AgentFinding> safeFindings = findings ?: []
    Map<String, Integer> counts = ReportNormalizer.countBySeverity(safeFindings)
    boolean failed = (map.containsKey("failed")) ? (map.failed as boolean) : false

    sh "mkdir -p ${params.resultsDir}"

    // JSON summary of all normalized findings.
    String summaryFile = "${params.resultsDir}/findings.json"
    def summary = [
            counts  : counts,
            findings: safeFindings.collect { it.toMap() }
    ]
    writeFile(file: summaryFile, text: JsonOutput.prettyPrint(JsonOutput.toJson(summary)))
    sharedMethods.info("Wrote findings summary: ${summaryFile}")

    // SARIF for code-scanning consumers.
    if (params.generateSarif) {
        String sarifPath = "${params.resultsDir}/${params.sarifFile}"
        writeFile(file: sarifPath, text: ReportNormalizer.toSarif(safeFindings))
        sharedMethods.info("Wrote SARIF report: ${sarifPath}")
    }

    if (params.archiveResults) {
        try {
            archiveArtifacts artifacts: "${params.resultsDir}/**", allowEmptyArchive: true, fingerprint: true
        } catch (err) {
            sharedMethods.warning("Could not archive results: ${err}")
        }
    }

    sharedMethods.addResultBadge(counts, failed, params.htmlBadge)
    return counts
}
