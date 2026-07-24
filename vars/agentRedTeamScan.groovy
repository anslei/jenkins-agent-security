#!/usr/bin/env groovy
import dev.agentsec.SharedMethodsAgentSec
import dev.agentsec.ReportNormalizer
import dev.agentsec.AgentFinding
import dev.agentsec.AgentSecException

import groovy.transform.Field

@Field VALID_PARAMETERS = ["garakTargetType", "garakTargetName", "garakProbes", "garakConfig",
                           "garakVersion", "resultsDir", "pythonBin", "failOnError", "verboseLogs"]

@Field
def sharedMethods = new SharedMethodsAgentSec(this)

/**
 * Dynamic red-team probing of an LLM / agent endpoint using NVIDIA garak.
 * Returns a List<AgentFinding> parsed from garak's JSONL report.
 */
List<AgentFinding> call(Map map = [:]) {
    sharedMethods.isMapValid(map, VALID_PARAMETERS)
    Map params = sharedMethods.parseParamsMap(map, VALID_PARAMETERS)

    List<AgentFinding> findings = []
    try {
        sh "mkdir -p ${params.resultsDir}"
        sharedMethods.installGarak(params.garakVersion, params.pythonBin)

        String reportPrefix = "${params.resultsDir}/garak"
        String probes = (params.garakProbes instanceof List) ? params.garakProbes.join(",") : "${params.garakProbes}"
        String targetNameArg = params.garakTargetName?.trim() ? "--target_name '${params.garakTargetName}'" : ""
        String configArg = params.garakConfig?.trim() ? "--config '${params.garakConfig}'" : ""

        sharedMethods.info("Running garak probes [${probes}] against ${params.garakTargetType} ...")
        // garak returns non-zero when hits are found; capture status instead of failing the shell.
        sh "garak --target_type ${params.garakTargetType} ${targetNameArg} ${configArg} --probes ${probes} --report_prefix '${reportPrefix}' || true"

        String reportFile = "${reportPrefix}.report.jsonl"
        if (fileExists(reportFile)) {
            findings = ReportNormalizer.parseGarak(readFile(file: reportFile))
        } else {
            sharedMethods.warning("garak report not found at ${reportFile}")
        }
        sharedMethods.info("garak produced ${findings.size()} finding(s).")
    } catch (err) {
        if (params.failOnError) {
            throw new AgentSecException("garak red-team scan failed.\n${err}")
        }
        sharedMethods.warning("garak red-team scan failed (failOnError=false): ${err}")
    }
    return findings
}
