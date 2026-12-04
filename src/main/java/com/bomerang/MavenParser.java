package com.bomerang;

import java.io.File;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

public class MavenParser implements DependencyParser {

    @Override
    public boolean supports(String fileName) {
        return fileName.equalsIgnoreCase("pom.xml");
    }

    /*
     * 로컬 parent 체인의 속성 및 관리 버전을 해석한다.
     * 원격 POM, BOM import, 활성 profile/실행 환경 선택은 수행하지 않는다.
     */
    @Override
    public List<DependencyNode> parse(
            File file
    ) throws Exception {
        List<File> chain = new ArrayList<>();
        collectLocalParents(file.getCanonicalFile(), chain, new java.util.HashSet<>());
        Map<String, String> properties = new HashMap<>();
        for (File pom : chain) properties.putAll(parseProperties(pom));
        Map<String, String> versions = new HashMap<>();
        Map<String, String> scopes = new HashMap<>();
        for (File pom : chain) {
            versions.putAll(parseManagedVersions(pom, properties));
            scopes.putAll(parseManagedScopes(pom, properties));
        }
        List<DependencyNode> nodes = parse(file, properties, versions, scopes);
        if (chain.size() > 1) for (DependencyNode node : nodes)
            node.setLocalVersionEvidence("maven_local_parent_model", chain.stream().map(File::toString).toList());
        return nodes;
    }

    /** Local parent lookup only: never invoke Maven or fetch remote artifacts. */
    private void collectLocalParents(File pom, List<File> chain, java.util.Set<File> visiting)
            throws Exception {
        if (visiting.size() >= 64 || !visiting.add(pom))
            throw new IllegalArgumentException("Cyclic or excessive local POM parent chain: " + pom);
        try {
            Document doc = parseDocument(pom);
            Element parent = getDirectChildElement(doc.getDocumentElement(), "parent");
            if (parent != null) {
                Element relative = getDirectChildElement(parent, "relativePath");
                String path = relative == null ? "../pom.xml" : relative.getTextContent().trim();
                if (!path.isEmpty()) { // <relativePath/> explicitly disables local lookup.
                    File candidate = new File(pom.getParentFile(), path).getCanonicalFile();
                    if (candidate.isDirectory()) candidate = new File(candidate, "pom.xml").getCanonicalFile();
                    String boundary = System.getProperty("bomerang.projectRoot");
                    boolean inside = boundary == null || candidate.toPath().startsWith(
                            new File(boundary).getCanonicalFile().toPath());
                    if (inside && candidate.isFile()) {
                        Map<String, String> expectedProperties = readProperties(doc);
                        Map<String, String> actualProperties = readProperties(parseDocument(candidate));
                        boolean matches = true;
                        for (String key : new String[]{"groupId", "artifactId", "version"}) {
                            String expected = resolveProperty(getTagValue(key, parent), expectedProperties);
                            String actual = resolveProperty(actualProperties.get("project." + key), actualProperties);
                            matches &= expected != null && expected.equals(actual) && !expected.contains("${");
                        }
                        if (matches) collectLocalParents(candidate, chain, visiting);
                    }
                }
            }
            chain.add(pom);
        } finally { visiting.remove(pom); }
    }

    /*
     * 부모 속성만 전달받는 파싱 방식
     */
    public List<DependencyNode> parse(
            File file,
            Map<String, String> parentProperties
    ) throws Exception {
        return parse(
                file,
                parentProperties,
                Map.of()
        );
    }

    /*
     * 부모 속성과 부모 dependencyManagement를
     * 모두 전달받는 파싱 방식
     */
    public List<DependencyNode> parse(
            File file,
            Map<String, String> parentProperties,
            Map<String, String> parentManagedVersions
    ) throws Exception {
        return parse(file, parentProperties, parentManagedVersions, Map.of());
    }

    public List<DependencyNode> parse(
            File file,
            Map<String, String> parentProperties,
            Map<String, String> parentManagedVersions,
            Map<String, String> parentManagedScopes
    ) throws Exception {
        List<DependencyNode> dependencies =
                new ArrayList<>();

        Document document =
                parseDocument(file);

        Map<String, String> childProperties =
                readProperties(document);

        Map<String, String> properties =
                mergeProperties(
                        parentProperties,
                        childProperties
                );

        Map<String, String> childManagedVersions =
                readManagedVersions(
                        document,
                        properties
                );

        Map<String, String> managedVersions =
                new HashMap<>(
                        parentManagedVersions
                );

        /*
         * 부모의 관리 버전보다 현재 POM의
         * dependencyManagement 설정이 우선한다.
         */
        managedVersions.putAll(
                childManagedVersions
        );
        Map<String, String> managedScopes = new HashMap<>(parentManagedScopes);
        managedScopes.putAll(parseManagedScopes(file, properties));

        NodeList dependencyList =
                document.getElementsByTagName(
                        "dependency"
                );

        for (int i = 0;
                i < dependencyList.getLength();
                i++) {

            Node node =
                    dependencyList.item(i);

            if (node.getNodeType()
                    != Node.ELEMENT_NODE) {
                continue;
            }

            Element element =
                    (Element) node;

            /*
             * project 바로 아래 dependencies에 선언된
             * 실제 프로젝트 의존성만 처리한다.
             *
             * dependencyManagement, plugin, profile 등의
             * dependency는 제외한다.
             */
            if (!isDirectProjectDependency(element)) {
                continue;
            }

            String groupId =
                    resolveProperty(
                            getTagValue(
                                    "groupId",
                                    element
                            ),
                            properties
                    );

            String artifactId =
                    resolveProperty(
                            getTagValue(
                                    "artifactId",
                                    element
                            ),
                            properties
                    );

            String version =
                    resolveProperty(
                            getTagValue(
                                    "version",
                                    element
                            ),
                            properties
                    );

            String scope =
                    getTagValue(
                            "scope",
                            element
                    );

            String optionalText =
                    getTagValue(
                            "optional",
                            element
                    );

            /*
             * dependency에 버전이 없다면
             * dependencyManagement에서 찾는다.
             */
            if (version == null
                    || version.isBlank()) {

                String dependencyKey =
                        groupId
                        + ":"
                        + artifactId;

                version =
                        managedVersions.getOrDefault(
                                dependencyKey,
                                "unknown (managed)"
                        );

                version =
                        resolveProperty(
                                version,
                                properties
                        );
            }

            if (scope == null
                    || scope.isBlank()) {
                scope = managedScopes.getOrDefault(managedScopeKey(groupId, artifactId, element), "compile");
            }

            boolean optional =
                    Boolean.parseBoolean(
                            optionalText
                    );

            DependencyNode dependency =
                    new DependencyNode(
                            groupId,
                            artifactId,
                            version,
                            scope,
                            optional,
                            0
                    );

            Element exclusionsElement = getDirectChildElement(element, "exclusions");
            if (exclusionsElement != null) {
                NodeList exclusions = exclusionsElement.getElementsByTagName("exclusion");
                for (int j = 0; j < exclusions.getLength(); j++) {
                    Element exclusion = (Element) exclusions.item(j);
                    String excludedGroup = resolveProperty(getTagValue("groupId", exclusion), properties);
                    String excludedArtifact = resolveProperty(getTagValue("artifactId", exclusion), properties);
                    if (excludedGroup != null && !excludedGroup.isBlank()
                            && excludedArtifact != null && !excludedArtifact.isBlank()) {
                        dependency.addExclusion(excludedGroup, excludedArtifact);
                    }
                }
            }
            dependencies.add(dependency);
        }

        return dependencies;
    }

    /*
     * XML 파일을 DOM Document로 변환한다.
     */
    private Document parseDocument(
            File file
    ) throws Exception {
        DocumentBuilderFactory factory =
                DocumentBuilderFactory
                        .newInstance();

        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);

        DocumentBuilder builder =
                factory.newDocumentBuilder();

        Document document =
                builder.parse(file);

        document
                .getDocumentElement()
                .normalize();

        return document;
    }

    /*
     * 특정 요소 안에 있는 태그 값을 읽는다.
     */
    private String getTagValue(
            String tagName,
            Element element
    ) {
        Element child = getDirectChildElement(element, tagName);
        return child == null ? null : child.getTextContent().trim();
    }

    /*
     * 해당 노드가 특정 태그 내부에 있는지 확인한다.
     */
    private boolean isInsideTag(
            Node node,
            String tagName
    ) {
        Node parent =
                node.getParentNode();

        while (parent != null) {
            if (parent.getNodeType()
                    == Node.ELEMENT_NODE
                    && tagName.equals(
                            parent.getNodeName()
                    )) {
                return true;
            }

            parent =
                    parent.getParentNode();
        }

        return false;
    }

    /*
     * project 바로 아래의 properties만 읽는다.
     *
     * profile, plugin 등의 properties를
     * 잘못 읽는 문제를 방지한다.
     */
    private Map<String, String> readProperties(
            Document document
    ) {
        Map<String, String> properties =
                new HashMap<>();

        Element projectElement =
                document.getDocumentElement();

        // Maven model coordinates used by imported BOM properties.
        Element modelParent = getDirectChildElement(projectElement, "parent");
        for (String key : new String[]{"groupId", "artifactId", "version"}) {
            Element valueElement = getDirectChildElement(projectElement, key);
            if (valueElement == null && !"artifactId".equals(key) && modelParent != null)
                valueElement = getDirectChildElement(modelParent, key);
            if (valueElement != null) {
                String value = valueElement.getTextContent().trim();
                if (!value.isEmpty()) {
                    properties.put("project." + key, value);
                    properties.put("pom." + key, value);
                }
            }
        }

        Element propertiesElement =
                getDirectChildElement(
                        projectElement,
                        "properties"
                );

        if (propertiesElement == null) {
            return properties;
        }

        NodeList children =
                propertiesElement
                        .getChildNodes();

        for (int i = 0;
                i < children.getLength();
                i++) {

            Node child =
                    children.item(i);

            if (child.getNodeType()
                    != Node.ELEMENT_NODE) {
                continue;
            }

            String propertyName =
                    child.getNodeName();

            String propertyValue =
                    child
                            .getTextContent()
                            .trim();

            properties.put(
                    propertyName,
                    propertyValue
            );
        }

        return properties;
    }

    /*
     * ${property.name} 형태의 값을 실제 값으로 바꾼다.
     *
     * 속성이 다른 속성을 참조하는 경우를 위해
     * 최대 10단계까지 반복해서 해석한다.
     */
    private String resolveProperty(
            String value,
            Map<String, String> properties
    ) {
        if (value == null) {
            return null;
        }

        String resolvedValue = value.trim();
        java.util.Set<String> seen = new java.util.HashSet<>();
        java.util.regex.Pattern expression = java.util.regex.Pattern.compile("\\$\\{([^}]+)}");
        for (int i = 0; i < 32 && seen.add(resolvedValue); i++) {
            java.util.regex.Matcher matcher = expression.matcher(resolvedValue);
            StringBuffer next = new StringBuffer();
            while (matcher.find()) {
                String replacement = properties.getOrDefault(matcher.group(1), matcher.group());
                matcher.appendReplacement(next, java.util.regex.Matcher.quoteReplacement(replacement));
            }
            matcher.appendTail(next);
            if (next.toString().equals(resolvedValue)) break;
            resolvedValue = next.toString();
        }
        return resolvedValue;
    }

    /*
     * dependencyManagement에 선언된
     * groupId:artifactId와 버전을 읽는다.
     */
    private Map<String, String> readManagedVersions(
            Document document,
            Map<String, String> properties
    ) {
        Map<String, String> managedVersions =
                new HashMap<>();

        NodeList dependencyList =
                document.getElementsByTagName(
                        "dependency"
                );

        for (int i = 0;
                i < dependencyList.getLength();
                i++) {

            Node node =
                    dependencyList.item(i);

            if (node.getNodeType()
                    != Node.ELEMENT_NODE) {
                continue;
            }

            Element element =
                    (Element) node;

            Node container = element.getParentNode();
            Node management = container == null ? null : container.getParentNode();
            if (management == null || !"dependencyManagement".equals(management.getNodeName())
                    || management.getParentNode() != document.getDocumentElement()) {
                continue;
            }

            String groupId =
                    resolveProperty(
                            getTagValue(
                                    "groupId",
                                    element
                            ),
                            properties
                    );

            String artifactId =
                    resolveProperty(
                            getTagValue(
                                    "artifactId",
                                    element
                            ),
                            properties
                    );

            String version =
                    resolveProperty(
                            getTagValue(
                                    "version",
                                    element
                            ),
                            properties
                    );

            if (groupId == null
                    || artifactId == null
                    || version == null
                    || version.isBlank()) {
                continue;
            }

            String dependencyKey =
                    groupId
                    + ":"
                    + artifactId;

            managedVersions.put(
                    dependencyKey,
                    version
            );
        }

        return managedVersions;
    }

    /*
     * project 바로 아래 dependencies의
     * 직접 의존성인지 확인한다.
     */
    private boolean isDirectProjectDependency(
            Element dependencyElement
    ) {
        Node dependenciesNode =
                dependencyElement
                        .getParentNode();

        if (dependenciesNode == null
                || dependenciesNode.getNodeType()
                != Node.ELEMENT_NODE
                || !"dependencies".equals(
                        dependenciesNode
                                .getNodeName()
                )) {
            return false;
        }

        Node projectNode =
                dependenciesNode
                        .getParentNode();

        return projectNode != null
                && projectNode.getNodeType()
                == Node.ELEMENT_NODE
                && "project".equals(
                        projectNode.getNodeName()
                );
    }

    /*
     * POM의 parent 정보를 읽는다.
     */
    public Optional<DependencyNode> parseParent(
            File file
    ) throws Exception {
        Document document =
                parseDocument(file);

        Element projectElement =
                document.getDocumentElement();

        Element parentElement =
                getDirectChildElement(
                        projectElement,
                        "parent"
                );

        if (parentElement == null) {
            return Optional.empty();
        }

        String groupId =
                getTagValue(
                        "groupId",
                        parentElement
                );

        String artifactId =
                getTagValue(
                        "artifactId",
                        parentElement
                );

        String version =
                getTagValue(
                        "version",
                        parentElement
                );

        if (groupId == null
                || artifactId == null
                || version == null) {
            return Optional.empty();
        }

        DependencyNode parent =
                new DependencyNode(
                        groupId,
                        artifactId,
                        version,
                        "import",
                        false,
                        0
                );

        return Optional.of(parent);
    }

    /*
     * 특정 요소 바로 아래의 자식 요소만 찾는다.
     */
    private Element getDirectChildElement(
            Element parent,
            String tagName
    ) {
        NodeList children =
                parent.getChildNodes();

        for (int i = 0;
                i < children.getLength();
                i++) {

            Node child =
                    children.item(i);

            if (child.getNodeType()
                    == Node.ELEMENT_NODE
                    && tagName.equals(
                            child.getNodeName()
                    )) {
                return (Element) child;
            }
        }

        return null;
    }

    /*
     * 외부에서 POM의 properties를 읽을 때 사용한다.
     */
    public Map<String, String> parseProperties(
            File file
    ) throws Exception {
        Document document =
                parseDocument(file);

        return readProperties(document);
    }

    /*
     * 외부에서 POM의 dependencyManagement를
     * 읽을 때 사용한다.
     */
    private String managedScopeKey(String group, String artifact, Element dependency) {
        Element typeElement = getDirectChildElement(dependency, "type");
        Element classifierElement = getDirectChildElement(dependency, "classifier");
        String type = typeElement == null ? "jar" : typeElement.getTextContent().trim();
        if (type.isEmpty()) type = "jar";
        String classifier = classifierElement == null ? "" : classifierElement.getTextContent().trim();
        return group + ":" + artifact + ":" + type + ":" + classifier;
    }

    public Map<String, String> parseManagedScopes(
            File file, Map<String, String> properties
    ) throws Exception {
        Map<String, String> scopes = new HashMap<>();
        Document document = parseDocument(file);
        Element management = getDirectChildElement(document.getDocumentElement(), "dependencyManagement");
        Element dependencies = management == null ? null : getDirectChildElement(management, "dependencies");
        if (dependencies == null) return scopes;
        NodeList children = dependencies.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            if (!(children.item(i) instanceof Element dependency)
                    || !"dependency".equals(dependency.getTagName())) continue;
            Element group = getDirectChildElement(dependency, "groupId");
            Element artifact = getDirectChildElement(dependency, "artifactId");
            Element scopeElement = getDirectChildElement(dependency, "scope");
            if (group == null || artifact == null || scopeElement == null) continue;
            String scope = resolveProperty(scopeElement.getTextContent(), properties);
            if (scope == null || scope.isBlank() || "import".equals(scope)) continue;
            String key = managedScopeKey(resolveProperty(group.getTextContent(), properties),
                    resolveProperty(artifact.getTextContent(), properties), dependency);
            scopes.put(key, scope);
        }
        return scopes;
    }

    public Map<String, String> parseManagedVersions(
            File file,
            Map<String, String> properties
    ) throws Exception {
        Document document =
                parseDocument(file);

        return readManagedVersions(
                document,
                properties
        );
    }

    /*
     * 부모와 자식의 properties를 합친다.
     * 동일한 속성은 자식 값이 우선한다.
     */
    public Map<String, String> mergeProperties(
            Map<String, String> parentProperties,
            Map<String, String> childProperties
    ) {
        Map<String, String> mergedProperties =
                new HashMap<>(
                        parentProperties
                );

        mergedProperties.putAll(
                childProperties
        );

        return mergedProperties;
    }

    /*
     * dependencyManagement 안의
     * type=pom, scope=import인 BOM을 찾는다.
     */
    public List<DependencyNode> parseImportedBoms(File file) throws Exception {
        return parseImportedBoms(file, Map.of());
    }

    public List<DependencyNode> parseImportedBoms(
            File file, Map<String, String> inheritedProperties
    ) throws Exception {
        List<DependencyNode> importedBoms =
                new ArrayList<>();

        Document document =
                parseDocument(file);

        Map<String, String> properties =
                mergeProperties(inheritedProperties, readProperties(document));

        NodeList dependencyList =
                document.getElementsByTagName(
                        "dependency"
                );

        for (int i = 0;
                i < dependencyList.getLength();
                i++) {

            Node node =
                    dependencyList.item(i);

            if (node.getNodeType()
                    != Node.ELEMENT_NODE) {
                continue;
            }

            Element element =
                    (Element) node;

            Node container = element.getParentNode();
            Node management = container == null ? null : container.getParentNode();
            if (management == null || !"dependencyManagement".equals(management.getNodeName())
                    || management.getParentNode() != document.getDocumentElement()) {
                continue;
            }

            String type =
                    getTagValue(
                            "type",
                            element
                    );

            String scope =
                    getTagValue(
                            "scope",
                            element
                    );

            if (!"pom".equals(type)
                    || !"import".equals(scope)) {
                continue;
            }

            String groupId =
                    resolveProperty(
                            getTagValue(
                                    "groupId",
                                    element
                            ),
                            properties
                    );

            String artifactId =
                    resolveProperty(
                            getTagValue(
                                    "artifactId",
                                    element
                            ),
                            properties
                    );

            String version =
                    resolveProperty(
                            getTagValue(
                                    "version",
                                    element
                            ),
                            properties
                    );

            if (groupId == null
                    || artifactId == null
                    || version == null
                    || version.isBlank()
                    || version.contains("${")) {
                continue;
            }

            importedBoms.add(
                    new DependencyNode(
                            groupId,
                            artifactId,
                            version,
                            "import",
                            false,
                            0
                    )
            );
        }

        return importedBoms;
    }
}
