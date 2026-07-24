import org.junit.Test
import dev.agentsec.Severity

import static org.junit.Assert.assertEquals
import static org.junit.Assert.assertTrue

class SeverityTest {

    @Test
    void normalizesAliases() {
        assertEquals(Severity.CRITICAL, Severity.normalize("Blocker"))
        assertEquals(Severity.HIGH, Severity.normalize("ERROR"))
        assertEquals(Severity.MEDIUM, Severity.normalize("warning"))
        assertEquals(Severity.LOW, Severity.normalize("minor"))
        assertEquals(Severity.INFO, Severity.normalize("note"))
    }

    @Test
    void unknownDefaultsToMedium() {
        assertEquals(Severity.MEDIUM, Severity.normalize("totally-unknown"))
        assertEquals(Severity.MEDIUM, Severity.normalize(null))
    }

    @Test
    void rankIsOrdered() {
        assertTrue(Severity.rank(Severity.CRITICAL) > Severity.rank(Severity.HIGH))
        assertTrue(Severity.rank(Severity.HIGH) > Severity.rank(Severity.MEDIUM))
        assertTrue(Severity.rank(Severity.MEDIUM) > Severity.rank(Severity.LOW))
        assertTrue(Severity.rank(Severity.LOW) > Severity.rank(Severity.INFO))
    }

    @Test
    void mapsToSarifLevel() {
        assertEquals("error", Severity.toSarifLevel(Severity.CRITICAL))
        assertEquals("error", Severity.toSarifLevel(Severity.HIGH))
        assertEquals("warning", Severity.toSarifLevel(Severity.MEDIUM))
        assertEquals("note", Severity.toSarifLevel(Severity.LOW))
    }
}
