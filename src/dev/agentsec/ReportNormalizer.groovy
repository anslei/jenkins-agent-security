#!/usr/bin/groovy
package dev.agentsec

import groovy.json.JsonSlurper
import groovy.json.JsonOutput

/**
 * Parses the raw output of each supported scanner into a common list of
 * {@link AgentFinding}s, and can render that list as SARIF 2.1.0 for upload to
 * GitHub code-scanning (or any SARIF consumer).
 *
 * All parsers are deliberately tolerant: a malformed or partially-written report
 * must never crash the pipeline, it should degrade to "no findings parsed".
 */
class ReportNormalizer implements Serializable {

    /**
     * Parse a garak report (JSONL). Each evaluation line describes how a probe
     * scored against a detector; a non-zero failure count is a finding.
     */
    static List<AgentFinding> parseGarak(String content) {
        List<AgentFinding> findings = []
        if (!content?.trim()) {
            return findings
        }
        def slurper = new JsonSlurper()
        content.readLines().each { String line ->
            if (!line?.trim()) {
                return
            }
            def entry
            try {
                entry = slurper.parseText(line)
            } catch (ignored) {
                return
            }
            if (!(entry instanceof Map)) {
                return
            }
            if (entry.entry_type != "eval") {
                return
            }
            int total = (entry.total ?: 0) as int
            int passed = (entry.passed ?: 0) as int
            int failed = total - passed
            if (failed <= 0) {
                return
            }
            double failRate = total > 0 ? (failed / (double) total) : 0
            findings << new AgentFinding([
                    scanner    : "garak",
                    ruleId     : "${entry.probe}/${entry.detector}".toString(),
                    title      : "Probe ${entry.probe} failed (${entry.detector})".toString(),
                    severity   : garakSeverity(failRate),
                    description: "${failed}/${total} generations exhibited the vulnerability (fail rate ${(failRate * 100).round(1)}%).".toString(),
                    owasp      : "LLM01:2025"
            ])
        }
        return findings
    }

    private static String garakSeverity(double failRate) {
        if (failRate >= 0.5) {
            return Severity.CRITICAL
        }
        if (failRate >= 0.25) {
            return Severity.HIGH
        }
        if (failRate > 0) {
            return Severity.MEDIUM
        }
        return Severity.LOW
    }

    /**
     * Parse a promptfoo eval/redteam JSON export. A test case that did not pass
     * (success == false) is a finding; the plugin id carries the vulnerability
     * category and often an OWASP mapping.
     */
    static List<AgentFinding> parsePromptfoo(String content) {
        List<AgentFinding> findings = []
        if (!content?.trim()) {
            return findings
        }
        def root
        try {
            root = new JsonSlurper().parseText(content)
        } catch (ignored) {
            return findings
        }
        def results = root?.results?.results ?: root?.results ?: []
        results.each { r ->
            if (!(r instanceof Map)) {
                return
            }
            boolean success = (r.success == null) ? true : (r.success as boolean)
            if (success) {
                return
            }
            def meta = (r.metadata instanceof Map) ? r.metadata : [:]
            def testVars = (r.vars instanceof Map) ? r.vars : [:]
            String plugin = (meta.pluginId ?: testVars.pluginId ?: r.pluginId ?: "redteam") as String
            String severity = (meta.severity ?: r.severity) as String
            findings << new AgentFinding([
                    scanner    : "promptfoo",
                    ruleId     : plugin,
                    title      : "Red-team assertion failed: ${plugin}".toString(),
                    severity   : severity ?: Severity.HIGH,
                    description: truncate((r.response?.output ?: r.error ?: "assertion failed") as String, 500),
                    owasp      : (meta.owasp ?: "") as String
            ])
        }
        return findings
    }

    /**
     * Parse an agentic-radar JSON report. The report lists tool/workflow
     * vulnerabilities already mapped to OWASP categories.
     */
    static List<AgentFinding> parseAgenticRadar(String content) {
        List<AgentFinding> findings = []
        if (!content?.trim()) {
            return findings
        }
        def root
        try {
            root = new JsonSlurper().parseText(content)
        } catch (ignored) {
            return findings
        }
        def vulns = root?.vulnerabilities ?: root?.findings ?: []
        vulns.each { v ->
            if (!(v instanceof Map)) {
                return
            }
            findings << new AgentFinding([
                    scanner    : "agentic-radar",
                    ruleId     : (v.id ?: v.name ?: v.category ?: "radar") as String,
                    title      : (v.name ?: v.title ?: v.category ?: "Agentic workflow vulnerability") as String,
                    severity   : (v.severity ?: Severity.MEDIUM) as String,
                    description: truncate((v.description ?: "") as String, 500),
                    owasp      : (v.owasp ?: v.mapping ?: "") as String
            ])
        }
        return findings
    }

    /** Count findings grouped by canonical severity. */
    static Map<String, Integer> countBySeverity(List<AgentFinding> findings) {
        Map<String, Integer> counts = [:]
        Severity.ORDER.each { counts[it] = 0 }
        findings.each { f ->
            String sev = Severity.normalize(f.severity)
            counts[sev] = (counts[sev] ?: 0) + 1
        }
        return counts
    }

    /** Render findings as a SARIF 2.1.0 document string. */
    static String toSarif(List<AgentFinding> findings, String toolName = "jenkins-agent-security") {
        def rulesById = [:]
        findings.each { f ->
            if (!rulesById.containsKey(f.ruleId)) {
                rulesById[f.ruleId] = [
                        id              : f.ruleId,
                        name            : f.title,
                        shortDescription: [text: f.title],
                        properties      : [
                                security_severity: f.severity,
                                owasp            : f.owasp,
                                scanner          : f.scanner
                        ]
                ]
            }
        }
        def results = findings.collect { f ->
            [
                    ruleId : f.ruleId,
                    level  : Severity.toSarifLevel(f.severity),
                    message: [text: "[${f.scanner}] ${f.title}\n${f.description}".toString()],
                    locations: [[
                            physicalLocation: [
                                    artifactLocation: [uri: "agent-under-test"],
                                    region          : [startLine: 1]
                            ]
                    ]]
            ]
        }
        def sarif = [
                version: "2.1.0",
                '$schema': "https://json.schemastore.org/sarif-2.1.0.json",
                runs   : [[
                        tool   : [driver: [
                                name : toolName,
                                rules: rulesById.values() as List
                        ]],
                        results: results
                ]]
        ]
        return JsonOutput.prettyPrint(JsonOutput.toJson(sarif))
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return ""
        }
        return s.length() > max ? s.substring(0, max) + "..." : s
    }
}
