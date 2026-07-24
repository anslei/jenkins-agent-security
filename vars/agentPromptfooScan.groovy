#!/usr/bin/env groovy
import dev.agentsec.SharedMethodsAgentSec
import dev.agentsec.ReportNormalizer
import dev.agentsec.AgentFinding
import dev.agentsec.AgentSecException

import groovy.transform.Field

@Field VALID_PARAMETERS = ["promptfooConfig", "promptfooVersion", "resultsDir", "failOnError", "verboseLogs"]

@Field
def sharedMethods = new SharedMethodsAgentSec(this)

/**
 * Declarative red-team / assertion testing using promptfoo.
 * Runs `promptfoo redteam run` against the provided config and returns findings
 * for every failed test case.
 */
List<AgentFinding> call(Map map = [:]) {
    sharedMethods.isMapValid(map, VALID_PARAMETERS)
    Map params = sharedMethods.parseParamsMap(map, VALID_PARAMETERS)

    if (!params.promptfooConfig?.trim()) {
        throw new AgentSecException("agentPromptfooScan requires 'promptfooConfig' pointing to a promptfooconfig.yaml")
    }

    List<AgentFinding> findings = []
    try {
        sh "mkdir -p ${params.resultsDir}"
        sharedMethods.ensurePromptfoo(params.promptfooVersion)

        String outputFile = "${params.resultsDir}/promptfoo-output.json"
        sharedMethods.info("Running promptfoo red team using ${params.promptfooConfig} ...")
        sh "npx --yes promptfoo@${params.promptfooVersion} redteam run -c '${params.promptfooConfig}' --output '${outputFile}' --no-progress-bar || true"

        if (fileExists(outputFile)) {
            findings = ReportNormalizer.parsePromptfoo(readFile(file: outputFile))
        } else {
            sharedMethods.warning("promptfoo output not found at ${outputFile}")
        }
        sharedMethods.info("promptfoo produced ${findings.size()} finding(s).")
    } catch (err) {
        if (params.failOnError) {
            throw new AgentSecException("promptfoo red-team scan failed.\n${err}")
        }
        sharedMethods.warning("promptfoo red-team scan failed (failOnError=false): ${err}")
    }
    return findings
}
