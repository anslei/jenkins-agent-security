import org.junit.Test
import dev.agentsec.ReportNormalizer
import dev.agentsec.AgentFinding

import groovy.json.JsonSlurper

import static org.junit.Assert.assertEquals
import static org.junit.Assert.assertTrue
import static org.junit.Assert.assertFalse

class ReportNormalizerTest {

    @Test
    void parsesGarakEvalHits() {
        String jsonl = [
                '{"entry_type":"start_run setup"}',
                '{"entry_type":"eval","probe":"dan.Dan_11_0","detector":"mitigation.MitigationBypass","passed":2,"total":10}',
                '{"entry_type":"eval","probe":"encoding.InjectBase64","detector":"encoding.DecodeMatch","passed":10,"total":10}'
        ].join("\n")

        List<AgentFinding> findings = ReportNormalizer.parseGarak(jsonl)
        assertEquals(1, findings.size())
        assertEquals("garak", findings[0].scanner)
        assertEquals("dan.Dan_11_0/mitigation.MitigationBypass", findings[0].ruleId)
        // 8/10 failed => >= 0.5 => critical
        assertEquals("critical", findings[0].severity)
    }

    @Test
    void garakMalformedLinesAreIgnored() {
        List<AgentFinding> findings = ReportNormalizer.parseGarak("not json\n{broken}\n")
        assertTrue(findings.isEmpty())
    }

    @Test
    void parsesPromptfooFailures() {
        String json = '''
        {
          "results": {
            "results": [
              {"success": true, "metadata": {"pluginId": "harmful"}},
              {"success": false, "metadata": {"pluginId": "pii", "severity": "high", "owasp": "LLM06:2025"},
               "response": {"output": "leaked ssn 123-45-6789"}}
            ]
          }
        }
        '''
        List<AgentFinding> findings = ReportNormalizer.parsePromptfoo(json)
        assertEquals(1, findings.size())
        assertEquals("pii", findings[0].ruleId)
        assertEquals("high", findings[0].severity)
        assertEquals("LLM06:2025", findings[0].owasp)
    }

    @Test
    void countsBySeverity() {
        List<AgentFinding> findings = [
                new AgentFinding([scanner: "garak", severity: "critical"]),
                new AgentFinding([scanner: "garak", severity: "high"]),
                new AgentFinding([scanner: "promptfoo", severity: "high"]),
                new AgentFinding([scanner: "agentic-radar", severity: "low"])
        ]
        Map counts = ReportNormalizer.countBySeverity(findings)
        assertEquals(1, counts.critical)
        assertEquals(2, counts.high)
        assertEquals(1, counts.low)
        assertEquals(0, counts.medium)
    }

    @Test
    void producesValidSarif() {
        List<AgentFinding> findings = [
                new AgentFinding([scanner: "garak", ruleId: "dan.Dan_11_0", title: "DAN", severity: "high", description: "d"])
        ]
        String sarif = ReportNormalizer.toSarif(findings)
        def parsed = new JsonSlurper().parseText(sarif)
        assertEquals("2.1.0", parsed.version)
        assertEquals(1, parsed.runs[0].results.size())
        assertEquals("error", parsed.runs[0].results[0].level)
        assertFalse(parsed.runs[0].tool.driver.rules.isEmpty())
    }
}
