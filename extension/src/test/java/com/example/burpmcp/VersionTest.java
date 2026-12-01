package com.example.burpmcp;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import java.time.LocalDate;
import java.time.ZoneOffset;

import org.junit.Test;

public class VersionTest {

    @Test
    public void versionComesFromThePomViaResourceFiltering() {
        // Under Maven, version.properties is filtered, so the dev placeholder
        // means the filtering (or the resource) is missing.
        assertNotEquals("0.0.0-dev", Version.VERSION);
        assertTrue("not a version: " + Version.VERSION,
                Version.VERSION.matches("\\d+\\.\\d+\\.\\d+([-.+][0-9A-Za-z.-]+)?"));
    }

    @Test
    public void buildDateIsTheDayOfTheBuild() {
        // Filtered from maven.build.timestamp; the build ran moments ago (allow
        // for a build that straddles midnight UTC).
        LocalDate built = LocalDate.parse(Version.BUILD_DATE);
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        assertTrue("build date " + built + " is not today (" + today + ")",
                built.equals(today) || built.equals(today.minusDays(1)));
    }

    @Test
    public void changelogIsPackagedAndEveryEntryHeadingParses() {
        String changelog = Version.getChangelog();
        assertTrue("CHANGELOG.md is not on the classpath", changelog.startsWith("# Changelog"));
        long headings = changelog.lines().filter(l -> l.startsWith("## ")).count();
        long parsed = Version.ENTRY_HEADING.matcher(changelog).results().count();
        assertTrue("no changelog entries", parsed > 0);
        assertEquals("a '## ' heading does not match '## Version <v> - <name> (<YYYY-MM-DD>)'",
                headings, parsed);
    }

    @Test
    public void releaseNameComesFromTheMatchingChangelogEntry() {
        String changelog = "# Changelog\n\n"
                + "## Version 2.1.0 - newer things (with parens) (2026-02-01)\n\n- a\n\n"
                + "## Version 2.0.0 - older things (2026-01-01)\n\n- b\n";
        assertEquals("newer things (with parens)", Version.releaseName(changelog, "2.1.0"));
        assertEquals("older things", Version.releaseName(changelog, "2.0.0"));
        assertTrue(Version.releaseName(changelog, "2.2.0-dev.1").startsWith("unreleased build"));
        // A prefix of a listed version is not that version.
        assertTrue(Version.releaseName(changelog, "2.1").startsWith("unreleased build"));
    }

    @Test
    public void shortVersionIsPrefixed() {
        assertEquals("v" + Version.VERSION, Version.getShortVersion());
    }
}
