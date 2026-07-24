import org.junit.Test
import dev.agentsec.SharedMethodsAgentSec

import static org.junit.Assert.assertTrue
import static org.junit.Assert.assertFalse

class GatingTest {

    private def helper() {
        // shouldFail / summaryLine do not touch the pipeline steps object.
        return new SharedMethodsAgentSec(null)
    }

    @Test
    void failsWhenAtOrAboveThreshold() {
        def m = helper()
        def counts = [info: 0, low: 0, medium: 0, high: 1, critical: 0]
        assertTrue(m.shouldFail(counts, "high"))
        assertTrue(m.shouldFail(counts, "medium"))
    }

    @Test
    void passesWhenBelowThreshold() {
        def m = helper()
        def counts = [info: 3, low: 2, medium: 0, high: 0, critical: 0]
        assertFalse(m.shouldFail(counts, "high"))
        assertFalse(m.shouldFail(counts, "medium"))
    }

    @Test
    void neverFailsWhenThresholdIsNone() {
        def m = helper()
        def counts = [info: 0, low: 0, medium: 0, high: 0, critical: 5]
        assertFalse(m.shouldFail(counts, "none"))
        assertFalse(m.shouldFail(counts, null))
    }

    @Test
    void criticalTriggersHighThreshold() {
        def m = helper()
        def counts = [info: 0, low: 0, medium: 0, high: 0, critical: 1]
        assertTrue(m.shouldFail(counts, "high"))
    }
}
