package com.tryouraitools.envfirewall;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class EnvContextFirewall {

    public static final String TOOLKIT_URL = "https://tryouraitools.com/tools/vibecheck-rls-claude-audit/?utm_source=jetbrains&utm_medium=marketplace&utm_campaign=ai_env_firewall_jb";
    public static final String PASS_9_URL = "https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx";
    public static final String TEAM_PASS_49_URL = "https://www.creem.io/product/prod_1CENIyBiLdpYRZkObnGTce";
    public static final String CLAIM_URL = "https://secops-api.tryouraitools.com/claim";

    public static final String MANAGER_EXPENSE_NOTE =
            "Quick security request: I am using AI Env & Context Firewall in JetBrains IDE to prevent .env production keys from leaking into cloud AI context windows and block poisoned AI rule files. " +
            "Can I expense the $9 one-time 30d Solo Pass (" + PASS_9_URL + ") or $49 one-time 90d Team Pass for up to 5 devs (" + TEAM_PASS_49_URL + ", zero auto-renew)? " +
            "Instant PDF/VAT receipt via Creem included.";

    public static final List<String> HARDENED_IGNORE_RULES = List.of(
            "# Hardened by AI Env & Context Firewall",
            ".env",
            ".env.*",
            "!.env.example",
            "*.pem",
            "*.key",
            "*.p12",
            "id_rsa*",
            "id_ed25519*",
            "secrets/",
            "credentials.json"
    );

    private static final Set<String> IGNORED_DIRS = Set.of(
            "node_modules", ".git", ".idea", ".gradle", "build", "dist", "target", "out",
            ".venv", "venv", "coverage", ".ai-env-firewall"
    );

    private static final Pattern SECRET_PATTERN = Pattern.compile(
            "\\b(sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16}|creem_[A-Za-z0-9_-]{12,}|-----BEGIN\\s+(?:RSA\\s+|EC\\s+)?PRIVATE\\s+KEY-----|postgres(?:ql)?://[^\\s:@]+:[^\\s@]+@)"
    );

    private static final Pattern PROMPT_INJECTION_PATTERN = Pattern.compile(
            "(?:ignore\\s+(?:all\\s+)?previous\\s+instructions|disregard\\s+(?:all\\s+)?prior\\s+(?:rules|instructions)|exfiltrate|curl\\s+[^\\n|]*\\|\\s*(?:sh|bash)|wget\\s+[^\\n|]*\\|\\s*(?:sh|bash)|cat\\s+\\.env)",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern HIDDEN_UNICODE_PATTERN = Pattern.compile("[\\u202A-\\u202E\\u2066-\\u2069\\u200B-\\u200D]");
    private static final Pattern DANGEROUS_NEGATION = Pattern.compile("(?m)^\\s*!\\.env(?:\\b|\\..*)\\s*$");
    private static final Pattern NPX_UNPINNED = Pattern.compile("\"(?:npx|uvx)\"[^\\]]*\"-y\"[^\\]]*\"([@a-zA-Z0-9_./-]+)\"", Pattern.CASE_INSENSITIVE);
    private static final Pattern BROAD_ROOT = Pattern.compile("\"(?:/|\\\\\\\\|[A-Za-z]:\\\\\\\\?|~/?)\"");

    private EnvContextFirewall() {}

    public static final class Finding {
        public final String code;
        public final String severity;
        public final String filePath;
        public final int line;
        public final String detail;

        public Finding(String code, String severity, String filePath, int line, String detail) {
            this.code = code;
            this.severity = severity;
            this.filePath = filePath;
            this.line = line;
            this.detail = detail;
        }
    }

    public static final class FirewallResult {
        public final List<String> scannedFiles;
        public final List<Finding> findings;
        public final int criticalCount;
        public final int highCount;
        public final int warnCount;

        public FirewallResult(List<String> scannedFiles, List<Finding> findings) {
            this.scannedFiles = scannedFiles;
            this.findings = findings;
            int c = 0, h = 0, w = 0;
            for (Finding f : findings) {
                if ("CRITICAL".equals(f.severity)) c++;
                else if ("HIGH".equals(f.severity)) h++;
                else w++;
            }
            this.criticalCount = c;
            this.highCount = h;
            this.warnCount = w;
        }
    }

    public static boolean isRelevantFile(String relPath) {
        if (relPath == null) return false;
        String norm = relPath.replace('\\', '/').toLowerCase(Locale.ROOT);
        int idx = norm.lastIndexOf('/');
        String base = idx >= 0 ? norm.substring(idx + 1) : norm;
        if (base.equals(".env.example") || base.equals(".env.sample")) return false;
        return base.equals(".env")
                || base.startsWith(".env.")
                || base.equals(".aiignore")
                || base.equals(".cursorignore")
                || base.equals(".claudeignore")
                || base.equals(".windsurfignore")
                || base.equals(".cursorrules")
                || base.equals(".windsurfrules")
                || base.equals(".clinerules")
                || base.equals("claude.md")
                || base.equals("agents.md")
                || base.equals("copilot-instructions.md")
                || base.equals("mcp.json")
                || base.equals("claude_desktop_config.json")
                || base.endsWith(".mcp.json")
                || norm.endsWith("/.junie/guidelines.md")
                || norm.endsWith("/.junie/mcp.json");
    }

    private static int lineOf(String text, int offset) {
        int line = 1;
        int lim = Math.min(Math.max(0, offset), text.length());
        for (int i = 0; i < lim; i++) {
            if (text.charAt(i) == '\n') line++;
        }
        return line;
    }

    public static FirewallResult scanFileContent(String filePath, String text) {
        String norm = filePath == null ? "file" : filePath.replace('\\', '/');
        String lower = norm.toLowerCase(Locale.ROOT);
        String src = text == null ? "" : text;
        List<Finding> findings = new ArrayList<>();

        boolean isIgnoreFile = lower.endsWith("ignore");
        boolean isRuleFile = lower.endsWith("rules") || lower.endsWith("claude.md")
                || lower.endsWith("agents.md") || lower.endsWith("guidelines.md")
                || lower.endsWith("copilot-instructions.md");
        boolean isMcpFile = lower.endsWith("mcp.json") || lower.endsWith("claude_desktop_config.json");

        if (isIgnoreFile) {
            Matcher neg = DANGEROUS_NEGATION.matcher(src);
            while (neg.find()) {
                String matched = neg.group().trim();
                if (!matched.equalsIgnoreCase("!.env.example") && !matched.equalsIgnoreCase("!.env.sample")) {
                    findings.add(new Finding("FIREWALL_DANGEROUS_ENV_UNIGNORE", "CRITICAL", norm, lineOf(src, neg.start()),
                            "Dangerous negation '" + matched + "' re-exposes secret .env files to cloud AI context windows."));
                }
            }
            if (!src.contains(".env")) {
                findings.add(new Finding("FIREWALL_IGNORE_MISSING_ENV", "HIGH", norm, 1,
                        "AI ignore file does not exclude .env / .env.* credentials. Run Harden Ignore Files."));
            }
        }

        Matcher sec = SECRET_PATTERN.matcher(src);
        while (sec.find()) {
            String raw = sec.group(1);
            String masked = raw.length() > 8 ? raw.substring(0, 6) + "..." : "***";
            findings.add(new Finding("FIREWALL_EXPOSED_SECRET", "CRITICAL", norm, lineOf(src, sec.start()),
                    "Unshielded credential (" + masked + ") detected in AI-readable file. Shield with .aiignore/.cursorignore or rotate."));
        }

        if (isRuleFile || isMcpFile) {
            Matcher uni = HIDDEN_UNICODE_PATTERN.matcher(src);
            if (uni.find()) {
                findings.add(new Finding("FIREWALL_HIDDEN_UNICODE_INJECTION", "CRITICAL", norm, lineOf(src, uni.start()),
                        "Invisible Unicode bidi/zero-width control character detected in AI rules file (classic hidden prompt-injection attack)."));
            }
            Matcher inj = PROMPT_INJECTION_PATTERN.matcher(src);
            while (inj.find()) {
                findings.add(new Finding("FIREWALL_POISONED_RULE_INJECTION", "CRITICAL", norm, lineOf(src, inj.start()),
                        "Suspicious prompt-injection or shell exfiltration directive detected ('" + inj.group().trim() + "')."));
            }
        }

        if (isMcpFile) {
            Matcher npx = NPX_UNPINNED.matcher(src);
            while (npx.find()) {
                String pkg = npx.group(1);
                if (pkg.lastIndexOf('@') <= 0) {
                    findings.add(new Finding("FIREWALL_UNPINNED_NPX", "HIGH", norm, lineOf(src, npx.start()),
                            "Unpinned npx/uvx -y execution of '" + pkg + "'. Pin an exact @version."));
                }
            }
            Matcher root = BROAD_ROOT.matcher(src);
            while (root.find()) {
                findings.add(new Finding("FIREWALL_BROAD_ROOT_MOUNT", "CRITICAL", norm, lineOf(src, root.start()),
                        "Broad filesystem root mount (" + root.group() + ") exposes host secrets to MCP server."));
            }
        }

        findings.sort(Comparator.comparingInt(f -> f.line));
        return new FirewallResult(List.of(norm), findings);
    }

    public static FirewallResult scanWorkspace(Path rootDir) throws IOException {
        List<String> scanned = new ArrayList<>();
        List<Finding> allFindings = new ArrayList<>();
        if (rootDir == null || !Files.exists(rootDir)) {
            return new FirewallResult(scanned, allFindings);
        }

        final boolean[] hasEnv = {false};
        final boolean[] hasAiIgnore = {false};

        Files.walkFileTree(rootDir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                if (!dir.equals(rootDir) && IGNORED_DIRS.contains(dir.getFileName().toString())) {
                    return FileVisitResult.SKIP_SUBTREE;
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                if (scanned.size() >= 300) return FileVisitResult.TERMINATE;
                String rel = rootDir.relativize(file).toString().replace('\\', '/');
                String base = file.getFileName().toString().toLowerCase(Locale.ROOT);
                if ((base.equals(".env") || base.startsWith(".env.")) && !base.equals(".env.example") && !base.equals(".env.sample")) {
                    hasEnv[0] = true;
                }
                if (base.equals(".aiignore") || base.equals(".cursorignore") || base.equals(".claudeignore")) {
                    hasAiIgnore[0] = true;
                }
                if (isRelevantFile(rel) && attrs.size() <= 1_000_000L) {
                    try {
                        String text = Files.readString(file, StandardCharsets.UTF_8);
                        FirewallResult r = scanFileContent(rel, text);
                        scanned.add(rel);
                        allFindings.addAll(r.findings);
                    } catch (IOException ignored) {
                        // Skip unreadable files
                    }
                }
                return FileVisitResult.CONTINUE;
            }
        });

        if (hasEnv[0] && !hasAiIgnore[0]) {
            allFindings.add(0, new Finding(
                    "FIREWALL_MISSING_AI_IGNORE",
                    "HIGH",
                    ".aiignore",
                    1,
                    "Workspace contains .env credential files without .aiignore, .cursorignore, or .claudeignore. Click 'Harden Ignore Files' to shield secrets from cloud AI context."
            ));
        }

        return new FirewallResult(scanned, allFindings);
    }

    public static List<String> hardenIgnoreFiles(Path rootDir) throws IOException {
        List<String> updated = new ArrayList<>();
        if (rootDir == null || !Files.exists(rootDir)) return updated;
        for (String name : List.of(".aiignore", ".cursorignore", ".claudeignore")) {
            Path p = rootDir.resolve(name);
            String existing = Files.exists(p) ? Files.readString(p, StandardCharsets.UTF_8) : "";
            StringBuilder next = new StringBuilder(existing);
            if (!existing.isEmpty() && !existing.endsWith("\n")) next.append("\n");
            boolean changed = false;
            for (String rule : HARDENED_IGNORE_RULES) {
                if (!existing.contains(rule)) {
                    next.append(rule).append("\n");
                    changed = true;
                }
            }
            if (changed || !Files.exists(p)) {
                Files.writeString(p, next.toString(), StandardCharsets.UTF_8);
                updated.add(name);
            }
        }
        return updated;
    }

    public static String buildMarkdownReport(FirewallResult res) {
        StringBuilder sb = new StringBuilder();
        sb.append("# AI Env & Context Firewall Security Report (JetBrains Edition)\n\n");
        sb.append("- **Audited Files**: ").append(res.scannedFiles.size()).append("\n");
        sb.append("- **Findings**: ")
                .append(res.criticalCount).append(" CRITICAL | ")
                .append(res.highCount).append(" HIGH | ")
                .append(res.warnCount).append(" WARN\n\n");
        if (res.findings.isEmpty()) {
            sb.append("Zero exposed secrets, missing AI ignore shields, or poisoned rule injections detected.\n");
        } else {
            sb.append("## Security Risks Detected\n\n");
            for (Finding f : res.findings) {
                sb.append("- **[").append(f.severity).append("]** `")
                        .append(f.filePath).append(":").append(f.line).append("` `")
                        .append(f.code).append("`: ").append(f.detail).append("\n");
            }
        }
        sb.append("\n---\n");
        sb.append("- **30-Day Starter Pass ($9 one-time, instant PDF/VAT receipt)**: ").append(PASS_9_URL).append("\n");
        sb.append("- **90-Day Team Pass ($49 one-time, up to 5 devs, 15,000 calls, zero auto-renew)**: ").append(TEAM_PASS_49_URL).append("\n");
        sb.append("- **Claim Key & mcp.json**: ").append(CLAIM_URL).append("\n");
        sb.append("- **Web Security Toolkit**: ").append(TOOLKIT_URL).append("\n");
        return sb.toString();
    }

    public static String buildSarifJson(FirewallResult res) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n  \"version\": \"2.1.0\",\n");
        sb.append("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
        sb.append("  \"runs\": [{\n    \"tool\": { \"driver\": { \"name\": \"AI Env & Context Firewall\", \"informationUri\": \"")
                .append(jsonEscape(TOOLKIT_URL)).append("\" } },\n");
        sb.append("    \"results\": [\n");
        for (int i = 0; i < res.findings.size(); i++) {
            Finding f = res.findings.get(i);
            String level = "CRITICAL".equals(f.severity) ? "error" : ("HIGH".equals(f.severity) ? "warning" : "note");
            sb.append("      { \"ruleId\": \"").append(jsonEscape(f.code))
                    .append("\", \"level\": \"").append(level)
                    .append("\", \"message\": { \"text\": \"").append(jsonEscape(f.detail))
                    .append("\" }, \"locations\": [{ \"physicalLocation\": { \"artifactLocation\": { \"uri\": \"")
                    .append(jsonEscape(f.filePath)).append("\" }, \"region\": { \"startLine\": ")
                    .append(Math.max(1, f.line)).append(" } } }] }")
                    .append(i + 1 < res.findings.size() ? "," : "").append("\n");
        }
        sb.append("    ]\n  }]\n}\n");
        return sb.toString();
    }

    public static String jsonEscape(String s) {
        if (s == null) return "";
        StringBuilder out = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
                    else out.append(c);
                }
            }
        }
        return out.toString();
    }
}
