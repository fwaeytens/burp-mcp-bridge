package com.example.burpmcp;

/**
 * Version information for Burp MCP Bridge.
 * This class provides version tracking and release information.
 */
public class Version {
    
    // Version components, all from the build:
    // - VERSION is <version> in extension/pom.xml and BUILD_DATE the day the jar
    //   was built (UTC), both copied into version.properties by Maven resource
    //   filtering;
    // - RELEASE_NAME is the name in this version's CHANGELOG.md entry (the
    //   repository's CHANGELOG.md is packaged next to this class).
    /** Matches a CHANGELOG.md entry heading: version, release name, release date.
     *  Declared first: RELEASE_NAME below uses it during class initialisation. */
    static final java.util.regex.Pattern ENTRY_HEADING = java.util.regex.Pattern.compile(
            "^## Version (\\S+) - (.+) \\((\\d{4}-\\d{2}-\\d{2})\\)$",
            java.util.regex.Pattern.MULTILINE);

    private static final String DEV_VERSION = "0.0.0-dev";
    private static final java.util.Properties BUILD = loadResourceProperties("version.properties");
    public static final String VERSION = buildProperty("version", DEV_VERSION);
    public static final String BUILD_DATE = buildProperty("build.date", "unknown");
    private static final String CHANGELOG = loadResourceText("CHANGELOG.md");
    public static final String RELEASE_NAME = releaseName(CHANGELOG, VERSION);

    // Feature tracking
    public static final int TOOL_COUNT = 24; // Total number of registered tools
    public static final boolean ASYNC_ENABLED = true;
    public static final boolean CONFIG_ENABLED = true;

    // Compatibility
    public static final String MIN_BURP_VERSION = "2026.4";
    public static final String MIN_JAVA_VERSION = "17";
    public static final String MONTOYA_API_VERSION = "2026.7";
    
    /**
     * Read a filtered build property. Outside a Maven build (e.g. an IDE
     * compiling without resource filtering) the placeholder is not replaced,
     * so report the fallback rather than a misleading value.
     */
    private static String buildProperty(String key, String fallback) {
        String v = BUILD.getProperty(key, "").trim();
        return (v.isEmpty() || v.contains("${")) ? fallback : v;
    }

    /**
     * The release name of {@code version}'s entry in the changelog, or a
     * placeholder for a build with no entry (e.g. a dev or CI pre-release build).
     */
    static String releaseName(String changelog, String version) {
        java.util.regex.Matcher m = ENTRY_HEADING.matcher(changelog);
        while (m.find()) {
            if (m.group(1).equals(version)) {
                return m.group(2);
            }
        }
        return "unreleased build (no changelog entry for " + version + ")";
    }

    private static java.util.Properties loadResourceProperties(String name) {
        java.util.Properties props = new java.util.Properties();
        try (java.io.InputStream in = Version.class.getResourceAsStream(name)) {
            if (in != null) {
                props.load(in);
            }
        } catch (java.io.IOException ignored) {
            // missing build info: callers fall back to placeholders
        }
        return props;
    }

    private static String loadResourceText(String name) {
        try (java.io.InputStream in = Version.class.getResourceAsStream(name)) {
            if (in != null) {
                return new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            }
        } catch (java.io.IOException ignored) {
            // fall through
        }
        return "";
    }

    /**
     * Get complete version information.
     */
    public static String getVersionInfo() {
        StringBuilder info = new StringBuilder();
        info.append("Burp MCP Bridge v").append(VERSION).append("\n");
        info.append("Release: ").append(RELEASE_NAME).append("\n");
        info.append("Build Date: ").append(BUILD_DATE).append("\n");
        info.append("Tools: ").append(TOOL_COUNT).append(" available\n");
        info.append("Features: ");
        
        if (ASYNC_ENABLED) info.append("Async Processing, ");
        if (CONFIG_ENABLED) info.append("Configuration Management, ");
        info.append("URL Encoding, Error Handling\n");
        
        info.append("Compatibility: Burp ").append(MIN_BURP_VERSION)
            .append("+, Java ").append(MIN_JAVA_VERSION)
            .append("+, Montoya API ").append(MONTOYA_API_VERSION)
            .append("\nManaged HTTP jobs require Burp Professional's Montoya 2026.7 HTTP engine.");
        
        return info.toString();
    }
    
    /**
     * Get short version string.
     */
    public static String getShortVersion() {
        return "v" + VERSION;
    }

    /**
     * Get the full changelog (CHANGELOG.md from the repository root, packaged
     * into the jar), or an empty string when it is not on the classpath.
     */
    public static String getChangelog() {
        return CHANGELOG;
    }
}
