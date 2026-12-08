package com.bomerang;

import java.io.File;
import java.nio.file.Files;
import java.util.*;
import java.util.regex.*;

/** Conservative reader for static, single-line default version catalog entries.
 * Groovy, rich versions, custom imports and multiline TOML are never evaluated.
 */
final class GradleVersionCatalog {
    record Library(String group, String name, String version) {}
    private final Map<String, Library> libraries = new HashMap<>();
    private final Map<String, List<String>> bundles = new HashMap<>();
    private final Map<String, String> versions = new HashMap<>();
    private final Map<String, String> rawLibraries = new LinkedHashMap<>();
    final File source;
    private static final String QUOTED = "(?:\"([^\"\\\\]*)\"|'([^'\\\\]*)')";
    private static final Pattern STRING = Pattern.compile("^" + QUOTED + "$");
    private GradleVersionCatalog(File source) { this.source = source; }
    private static String string(String raw) {
        if (raw == null) return null;
        Matcher m = STRING.matcher(raw.trim());
        return m.matches() ? (m.group(1) != null ? m.group(1) : m.group(2)) : null;
    }
    private static String alias(String name) { return name.replaceAll("[-_.]+", "."); }
    static GradleVersionCatalog find(File build) throws Exception {
        File boundary = System.getProperty("bomerang.projectRoot") == null ? null
                : new File(System.getProperty("bomerang.projectRoot")).getCanonicalFile();
        for (File dir = build.getCanonicalFile().getParentFile(); dir != null; dir = dir.getParentFile()) {
            if (boundary != null && !dir.toPath().startsWith(boundary.toPath())) break;
            File catalog = new File(dir, "gradle/libs.versions.toml");
            if (catalog.isFile()) {
                File canonical = catalog.getCanonicalFile();
                if (boundary != null && !canonical.toPath().startsWith(boundary.toPath())) return null;
                return read(canonical);
            }
            if (new File(dir,"settings.gradle").isFile() || new File(dir,"settings.gradle.kts").isFile()) break;
        }
        return null;
    }
    private static GradleVersionCatalog read(File file) throws Exception {
        GradleVersionCatalog result = new GradleVersionCatalog(file);
        String section = "";
        String skipEnd = null;
        Set<String> seen = new HashSet<>();
        for (String original : Files.readAllLines(file.toPath())) {
            String line = stripComment(original).trim();
            if (line.isEmpty()) continue;
            if (skipEnd != null) { if (line.endsWith(skipEnd)) skipEnd=null; continue; }
            if (line.startsWith("[") && line.endsWith("]") && !line.matches("\\[[A-Za-z]+]")) { section=""; continue; }
            if (line.matches("\\[[A-Za-z]+]")) { section = line.substring(1,line.length()-1); continue; }
            int eq = line.indexOf('=');
            if (eq < 1) continue;
            String key = line.substring(0,eq).trim(), value = line.substring(eq+1).trim();
            if (!key.matches("[A-Za-z0-9_-]+")) continue;
            if ((value.startsWith("{") && !value.endsWith("}"))
                    || (value.startsWith("[") && !value.endsWith("]"))) {
                skipEnd=value.startsWith("{")?"}":"]"; continue;
            }
            String id = section+":"+key;
            if (!seen.add(id)) throw new IllegalArgumentException("Duplicate catalog key: " + id);
            switch (section) {
                case "versions" -> { String v=string(value); if(v!=null) result.versions.put(key,v); }
                case "libraries" -> result.rawLibraries.put(key,value);
                case "bundles" -> {
                    if (value.startsWith("[") && value.endsWith("]")) {
                        List<String> names = new ArrayList<>(); boolean valid=true;
                        for(String part:value.substring(1,value.length()-1).split(",")) {
                            if (part.isBlank()) continue;
                            String name=string(part); if(name==null){ valid=false;break; } names.add(alias(name));
                        }
                        if(valid) result.bundles.put(alias(key), names);
                    }
                }
                default -> { }
            }
        }
        Set<String> collisions=new HashSet<>();
        for (var entry:result.rawLibraries.entrySet()) {
            String normalized=alias(entry.getKey());
            if(!collisions.add(normalized)) throw new IllegalArgumentException("Ambiguous catalog alias: "+normalized);
            String raw=entry.getValue(), module=string(raw), version=null;
            if(module==null && raw.startsWith("{") && raw.endsWith("}")) {
                Map<String,String> fields=new HashMap<>(); boolean valid=true;
                // Only flat quoted values are accepted. Nested/rich tables stay unsupported.
                for(String part:raw.substring(1,raw.length()-1).split(",")) {
                    if(part.isBlank()) continue;
                    int eq=part.indexOf('='); if(eq<1){valid=false;break;}
                    String k=part.substring(0,eq).trim(),v=string(part.substring(eq+1));
                    if(v==null || fields.putIfAbsent(k,v)!=null){valid=false;break;}
                }
                if(!valid) continue;
                module=fields.get("module");
                if(module==null && fields.containsKey("group") && fields.containsKey("name"))
                    module=fields.get("group")+":"+fields.get("name");
                version=fields.get("version");
                if(fields.containsKey("version.ref")) {
                    if(version!=null) continue;
                    version=result.versions.get(fields.get("version.ref"));
                }
            }
            if(module==null) continue;
            String[] parts=module.split(":",-1);
            if(parts.length<2 || parts.length>3 || parts[0].isBlank() || parts[1].isBlank()) continue;
            if(parts.length==3) version=parts[2];
            result.libraries.put(normalized,new Library(parts[0],parts[1],version==null?"":version));
        }
        return result;
    }
    List<Library> lookup(String accessor) {
        String name=accessor.replaceFirst("\\.get$", "");
        if(name.startsWith("bundles.")) {
            List<String> members=bundles.get(name.substring(8));
            if(members==null || members.stream().anyMatch(n->!libraries.containsKey(n))) return List.of();
            return members.stream().map(libraries::get).toList();
        }
        Library library=libraries.get(name);
        return library==null?List.of():List.of(library);
    }
    private static String stripComment(String line) {
        char quote=0;
        for(int i=0;i<line.length();i++) {
            char c=line.charAt(i);
            if(quote==0 && (c=='\'' || c=='"')) quote=c;
            else if(c==quote) quote=0;
            else if(c=='#' && quote==0) return line.substring(0,i);
        }
        return line;
    }
}
