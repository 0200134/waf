package org.example.demoss;


import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Map;

@Service
public class DeterministicPatchGenerator {

    private static final Logger log = LoggerFactory.getLogger(DeterministicPatchGenerator.class);
    private static final DateTimeFormatter FILE_TIME_FMT = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");

    private final WafProperties properties;

    // 룰 ID별 검증된 Unified Diff 템플릿
    private static final Map<String, String> PATCH_TEMPLATES = Map.of(
            "RULE_DOTFILE_SCAN", """
                    --- a/src/main/java/org/example/demoss/SecurityConfig.java
                    +++ b/src/main/java/org/example/demoss/SecurityConfig.java
                    @@ -10,6 +10,7 @@ public class SecurityConfig {
                         public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
                             http
                                 .authorizeHttpRequests(auth -> auth
                    +                .requestMatchers("/**/.env", "/**/.git/**", "/**/actuator/**").denyAll()
                                     .anyRequest().authenticated()
                                 );
                             return http.build();
                    """,
            "RULE_PATH_TRAVERSAL", """
                    --- a/src/main/java/org/example/demoss/SecurityConfig.java
                    +++ b/src/main/java/org/example/demoss/SecurityConfig.java
                    @@ -1,5 +1,14 @@
                     package org.example.demoss;
                    +import org.springframework.security.web.firewall.HttpFirewall;
                    +import org.springframework.security.web.firewall.StrictHttpFirewall;
                    +
                    +// StrictHttpFirewall 빈을 명시적으로 등록해 경로 탐색(../, %2e%2e) 원천 차단
                    +@Bean
                    +public HttpFirewall strictHttpFirewall() {
                    +    StrictHttpFirewall firewall = new StrictHttpFirewall();
                    +    firewall.setAllowUrlEncodedPercent(false);
                    +    firewall.setAllowUrlEncodedSlash(false);
                    +    return firewall;
                    +}
                    """,
            "RULE_SQL_INJECTION", """
                    --- a/src/main/java/org/example/demoss/WafHardeningAdvice.java
                    +++ b/src/main/java/org/example/demoss/WafHardeningAdvice.java
                    @@ -0,0 +1,8 @@
                    +// [권고] SQLi 패턴 탐지됨:
                    +// 1. 모든 쿼리에 JPA Parameter Binding(:param) 또는 PreparedStatement 사용 확인
                    +// 2. Native Query 내 문자열 결합(+) 제거
                    +// 3. 입력 파라미터에 @Pattern / @Size Bean Validation 적용
                    """,
            "RULE_SCANNER_BURST", """
                    --- a/src/main/resources/application.properties
                    +++ b/src/main/resources/application.properties
                    @@ -1,2 +1,4 @@
                    +# [권고] 404/401 폭주 스캐너 탐지됨: 차단 TTL 강화 및 Actuator 노출 최소화
                    +waf.redis.block-ttl=30m
                    +management.endpoints.web.exposure.include=health
                    """
    );

    public DeterministicPatchGenerator(WafProperties properties) {
        this.properties = properties;
    }

    public void generatePatch(String clientIp, String ruleId, String evidence) {
        try {
            String diffBody = PATCH_TEMPLATES.getOrDefault(ruleId,
                    "# No template mapped for rule: " + ruleId + "\n");

            Path outputDir = Paths.get(properties.getAi().getPatchOutputDir());
            Files.createDirectories(outputDir);

            String timestamp = LocalDateTime.now().format(FILE_TIME_FMT);
            String safeIp = clientIp.replaceAll("[^a-zA-Z0-9._-]", "_");
            String fileName = String.format("waf-%s-%s-%s.patch", ruleId.toLowerCase(), timestamp, safeIp);

            String header = """
                    # Deterministic WAF Auto-Generated Security Patch
                    # Rule ID: %s
                    # Blocked IP: %s
                    # Evidence: %s
                    # Generated At: %s

                    """.formatted(ruleId, clientIp, evidence, timestamp);

            Path targetFile = outputDir.resolve(fileName);
            Files.writeString(targetFile, header + diffBody, StandardCharsets.UTF_8);
            log.warn("[WAF-Patch] 결정론적 패치 파일 생성 완료 -> {}", targetFile.toAbsolutePath());
        } catch (Exception e) {
            log.warn("[WAF-Patch] 패치 파일 생성 실패 (IP={}, Rule={}): {}", clientIp, ruleId, e.getMessage());
        }
    }
}