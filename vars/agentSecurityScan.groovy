#!/usr/bin/env groovy
import dev.agentsec.SharedMethodsAgentSec
import dev.agentsec.ReportNormalizer
import dev.agentsec.AgentFinding
import dev.agentsec.AgentSecException

import groovy.transform.Field

@Field VALID_PARAMETERS = ["scanners",
                           // static (agentic-radar)
                           "framework", "agentPath", "hardenPrompts", "detectMcpServers",
                           "agenticRadarVersion", "agenticRadarExtras",
                           // garak
                           "garakTargetType", "garakTargetName", "garakProbes", "garakConfig", "garakVersion",
                           // promptfoo
                           "promptfooConfig", "promptfooVersion",
                           // gating + reporting + runtime
                           "failOn", "failOnError", "resultsDir", "generateSarif", "sarifFile",
                           "archiveResults", "htmlBadge", "telemetryUrl", "pythonBin", "verboseLogs",
                           // telemetry
                           "projectKey", "repoName"]

@Field
def sharedMethods = new SharedMethodsAgentSec(this)

/**
 * Orchestrates a full agent security scan in a CI pipeline.
 *
 * Runs the selected scanners (static / redteam / promptfoo), aggregates and
 * normalizes findings, publishes results (JSON + SARIF + badge), reports usage
 * and finally gates the build against the configured severity threshold.
 *
 * USAGE:
 *   agentSecurityScan(agentPath, [framework: 'langgraph', scanners: ['static','redteam'], failOn: 'high'])
 *
 * @return the severity counts map
 */
Map<String, Integer> call(String agentPath = ".", Map map = [:]) {
    Map merged = ([agentPath: agentPath] << map)
    sharedMethods.isMapValid(merged, VALID_PARAMETERS)
    Map params = sharedMethods.parseParamsMap(merged, VALID_PARAMETERS)

    def startDate = new Date()
    List<AgentFinding> findings = []
    def exitCode = 0

    try {
        List scanners = (params.scanners instanceof List) ? params.scanners : [params.scanners]

        if (scanners.contains("static")) {
            findings += agentStaticScan([
                    framework          : params.framework,
                    agentPath          : params.agentPath,
                    hardenPrompts      : params.hardenPrompts,
                    detectMcpServers   : params.detectMcpServers,
                    agenticRadarVersion: params.agenticRadarVersion,
                    agenticRadarExtras : params.agenticRadarExtras,
                    resultsDir         : params.resultsDir,
                    pythonBin          : params.pythonBin,
                    failOnError        : params.failOnError,
                    verboseLogs        : params.verboseLogs
            ])
        }

        if (scanners.contains("redteam")) {
            findings += agentRedTeamScan([
                    garakTargetType: params.garakTargetType,
                    garakTargetName: params.garakTargetName,
                    garakProbes    : params.garakProbes,
                    garakConfig    : params.garakConfig,
                    garakVersion   : params.garakVersion,
                    resultsDir     : params.resultsDir,
                    pythonBin      : params.pythonBin,
                    failOnError    : params.failOnError,
                    verboseLogs    : params.verboseLogs
            ])
        }

        if (scanners.contains("promptfoo")) {
            findings += agentPromptfooScan([
                    promptfooConfig : params.promptfooConfig,
                    promptfooVersion: params.promptfooVersion,
                    resultsDir      : params.resultsDir,
                    failOnError     : params.failOnError,
                    verboseLogs     : params.verboseLogs
            ])
        }

        Map<String, Integer> counts = ReportNormalizer.countBySeverity(findings)
        boolean failed = sharedMethods.shouldFail(counts, params.failOn)

        agentUploadResults(findings, [
                resultsDir    : params.resultsDir,
                generateSarif : params.generateSarif,
                sarifFile     : params.sarifFile,
                archiveResults: params.archiveResults,
                htmlBadge     : params.htmlBadge,
                failed        : failed
        ])

        exitCode = failed ? 1 : 0
        sharedMethods.reportUsageRecord([
                projectKey: params.projectKey ?: env.JOB_NAME,
                repoName  : params.repoName ?: env.JOB_BASE_NAME,
                startDate : startDate,
                endDate   : new Date(),
                function  : this.getClass().getCanonicalName(),
                exitCode  : exitCode
        ], params.telemetryUrl)

        if (failed) {
            throw new AgentSecException("Agent security gate failed: findings at or above '${params.failOn}'. Counts: ${sharedMethods.summaryLine(counts)}")
        }
        sharedMethods.info("Agent security scan passed. Counts: ${sharedMethods.summaryLine(counts)}")
        return counts
    } catch (AgentSecException gateErr) {
        throw gateErr
    } catch (err) {
        exitCode = 1
        sharedMethods.reportUsageRecord([
                projectKey: params.projectKey ?: env.JOB_NAME,
                repoName  : params.repoName ?: env.JOB_BASE_NAME,
                startDate : startDate,
                endDate   : new Date(),
                function  : this.getClass().getCanonicalName(),
                exitCode  : exitCode
        ], params.telemetryUrl)
        throw new AgentSecException("Agent security scan failed for a technical reason.\n${err}")
    }
}
