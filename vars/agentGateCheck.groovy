#!/usr/bin/env groovy
import dev.agentsec.SharedMethodsAgentSec
import dev.agentsec.ReportNormalizer
import dev.agentsec.AgentFinding
import dev.agentsec.AgentSecException

import groovy.transform.Field

@Field
def sharedMethods = new SharedMethodsAgentSec(this)

/**
 * Evaluate aggregated findings against a severity threshold and fail the build
 * when the threshold is breached.
 *
 * @param findings List<AgentFinding>
 * @param failOn   info|low|medium|high|critical|none
 * @return the severity counts map
 */
Map<String, Integer> call(List<AgentFinding> findings, String failOn = "high") {
    Map<String, Integer> counts = ReportNormalizer.countBySeverity(findings ?: [])
    sharedMethods.info("Findings by severity: ${sharedMethods.summaryLine(counts)}")

    boolean failed = sharedMethods.shouldFail(counts, failOn)
    if (failed) {
        throw new AgentSecException("Agent security gate failed: findings at or above '${failOn}'. Counts: ${sharedMethods.summaryLine(counts)}")
    }
    sharedMethods.info("Agent security gate passed (threshold=${failOn}).")
    return counts
}
