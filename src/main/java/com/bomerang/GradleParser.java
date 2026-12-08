package com.bomerang;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class GradleParser implements DependencyParser {

    /*
     * 지원 형식:
     *
     * implementation 'group:artifact:version'
     * implementation("group:artifact:version")
     * testImplementation "group:artifact:version"
     */
    private static final Pattern DEPENDENCY_PATTERN =
        Pattern.compile(
            "(?:^|(?<=[{;]))[\\t ]*"
            + "(implementation|api|compileOnly|runtimeOnly"
            + "|testImplementation|testRuntimeOnly|extraCompileOnly|testCompileOnly|androidTestImplementation|androidTestRuntimeOnly|optional|provided|opensamlFiveMain|testFixturesImplementation)"
            + "[\\t ]*\\(?\\s*"
            + "[\"']([^:\"'\\s]+):([^:\"'\\s]+)(?::([^\"'\\s]+))?[\"']"
            + "(?:\\s*\\))?",
            Pattern.MULTILINE
        );

    @Override
    public boolean supports(String fileName) {
        String name = fileName.toLowerCase(java.util.Locale.ROOT);
        return !name.equals("settings.gradle") && !name.equals("settings.gradle.kts")
                && (name.endsWith(".gradle") || name.endsWith(".gradle.kts"));
    }

    @Override
    public List<DependencyNode> parse(File file) throws Exception {
        List<DependencyNode> dependencies =
                new ArrayList<>();

        // 줄 단위가 아니라 파일 전체를 읽는다.
        String content = Files.readString(
                file.toPath(),
                StandardCharsets.UTF_8
        );

        String masked = mask(content);
        boolean[] dependencyContext = dependencyContext(masked);
        Matcher matcher = DEPENDENCY_PATTERN.matcher(content);

        while (matcher.find()) {
            String configuration = matcher.group(1);
            if (!dependencyContext[matcher.start(1)]) continue;
            String groupId = matcher.group(2);
            String artifactId = matcher.group(3);
            String version = matcher.group(4);
            if (version == null) version = "";

            String scope =
                    convertConfigurationToScope(configuration);

            DependencyNode dependency =
                    new DependencyNode(
                            groupId,
                            artifactId,
                            version,
                            scope,
                            "optional".equals(configuration),
                            0
                    );

            dependencies.add(dependency);
        }

        GradleVersionCatalog catalog = GradleVersionCatalog.find(file);
        if (catalog != null) {
            Pattern aliases = Pattern.compile(
                "(?:^|(?<=[{;]))[\\t ]*(implementation|api|compileOnly|runtimeOnly|extraCompileOnly|testCompileOnly|testImplementation|testRuntimeOnly|androidTestImplementation|androidTestRuntimeOnly|optional|provided|opensamlFiveMain|testFixturesImplementation)"
                + "[\\t ]*\\(?[\\t ]*libs\\.([A-Za-z0-9_.]+)(?:\\(\\))?[\\t ]*\\)?(?=[\\t ]*(?:$|[;{}]|//))", Pattern.MULTILINE);
            Matcher alias = aliases.matcher(content);
            while (alias.find()) {
                if (!dependencyContext[alias.start(1)]) continue;
                List<GradleVersionCatalog.Library> values = catalog.lookup(alias.group(2));
                if (values.isEmpty()) System.err.println("[!] Unsupported or unknown Gradle alias: " + alias.group(2));
                for (GradleVersionCatalog.Library value : values) {
                    DependencyNode node = new DependencyNode(value.group(), value.name(), value.version(),
                            convertConfigurationToScope(alias.group(1)), "optional".equals(alias.group(1)), 0);
                    node.setLocalVersionEvidence("gradle_version_catalog", List.of(catalog.source.toString()));
                    dependencies.add(node);
                }
            }
        }
        if (catalog == null && Pattern.compile("\\blibs\\.[A-Za-z_]").matcher(masked).find())
            System.err.println("[!] Gradle version catalog unavailable; alias declarations not resolved");
        return dependencies;
    }

    // Preserve offsets while masking comments and string bodies, including braces in strings.
    private String mask(String content) {
        return Pattern.compile("'''[\\s\\S]*?'''|\"\"\"[\\s\\S]*?\"\"\"|/\\*[\\s\\S]*?\\*/|//[^\\n]*|'(?:\\\\.|[^'\\\\])*'|\"(?:\\\\.|[^\"\\\\])*\"")
            .matcher(content).replaceAll(m -> m.group().replaceAll("[^\\n]", " "));
    }

    private boolean[] dependencyContext(String masked) {
        boolean[] allowed = new boolean[masked.length()];
        Deque<String> blocks = new ArrayDeque<>();
        int dependencies = 0, forbidden = 0;
        for (int i=0;i<masked.length();i++) {
            char c=masked.charAt(i);
            if(c=='{') {
                int end=i;
                while(end>0 && Character.isWhitespace(masked.charAt(end-1))) end--;
                int start=end;
                while(start>0 && Character.isJavaIdentifierPart(masked.charAt(start-1))) start--;
                String block=masked.substring(start,end);
                blocks.push(block);
                if(block.equals("dependencies")) dependencies++;
                if(block.equals("constraints") || block.equals("buildscript")) forbidden++;
            } else if(c=='}' && !blocks.isEmpty()) {
                String block=blocks.pop();
                if(block.equals("dependencies")) dependencies--;
                if(block.equals("constraints") || block.equals("buildscript")) forbidden--;
            }
            allowed[i]=dependencies>0 && forbidden==0 && !Character.isWhitespace(c);
        }
        return allowed;
    }

    private String convertConfigurationToScope(
            String configuration
    ) {
        switch (configuration) {
            case "opensamlFiveMain":
                return "unknown";
            case "compileOnly":
            case "extraCompileOnly":
            case "provided":
                return "provided";

            case "runtimeOnly":
                return "runtime";

            case "testImplementation":
            case "testRuntimeOnly":
            case "testCompileOnly":
            case "androidTestImplementation":
            case "androidTestRuntimeOnly":
            case "testFixturesImplementation":
                return "test";

            case "implementation":
            case "api":
                return "compile";

            default:
                return "compile";
        }
    }
}