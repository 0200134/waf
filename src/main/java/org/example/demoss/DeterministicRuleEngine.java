package org.example.demoss;


import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

@Service
public class DeterministicRuleEngine {

    private static final Logger log = LoggerFactory.getLogger(DeterministicRuleEngine.class);

    // 10초 내 404/401 에러 5회 이상이면 자동 스캐너로 판정
    private static final int BURST_THRESHOLD = 5;
    private static final Duration BURST_WINDOW = Duration.ofSeconds(10);

    private final WafProperties properties;
    private final StringRedisTemplate redisTemplate;
    private final DeterministicPatchGenerator patchGenerator;

    private static final Map<String, Pattern> SIGNATURE_RULES = new LinkedHashMap<>();

    static {
        SIGNATURE_RULES.put("RULE_DOTFILE_SCAN",
                Pattern.compile("(?i)(/\\.env|/\\.git|/\\.htaccess|/wp-admin|/actuator/env)"));
        SIGNATURE_RULES.put("RULE_PATH_TRAVERSAL",
                Pattern.compile("(?i)(\\.\\./|%2e%2e%2f|%2e%2e/|/etc/passwd)"));
        SIGNATURE_RULES.put("RULE_SQL_INJECTION",
                Pattern.compile("(?i)(union\\s+select|or\\s+1=1|drop\\s+table|'\\s*or\\s*'1'='1)"));
    }

    public DeterministicRuleEngine(WafProperties properties,
                                   StringRedisTemplate redisTemplate,
                                   DeterministicPatchGenerator patchGenerator) {
        this.properties = properties;
        this.redisTemplate = redisTemplate;
        this.patchGenerator = patchGenerator;
    }

    /**
     * 요청 URI, 쿼리, 응답 상태 코드를 결정론적으로 검사하고 악성 시 즉시 차단합니다.
     * @return 차단되었으면 true
     */
    public boolean inspectAndBlock(String clientIp, String requestUri, String queryString, int statusCode) {
        String fullTarget = (queryString == null || queryString.isBlank())
                ? requestUri
                : requestUri + "?" + queryString;

        // 1. 시그니처 기반 즉시 탐지 (1회라도 걸리면 바로 차단)
        for (Map.Entry<String, Pattern> entry : SIGNATURE_RULES.entrySet()) {
            if (entry.getValue().matcher(fullTarget).find()) {
                blockAndPatch(clientIp, entry.getKey(), "Signature matched: " + fullTarget);
                return true;
            }
        }

        // 2. 행위 기반 탐지 (Redis 카운터로 10초 내 404/401 폭주 감지)
        if (statusCode == 404 || statusCode == 401) {
            String burstKey = "waf:burst:" + clientIp;
            Long count = redisTemplate.opsForValue().increment(burstKey);
            if (count != null && count == 1L) {
                redisTemplate.expire(burstKey, BURST_WINDOW);
            }
            if (count != null && count >= BURST_THRESHOLD) {
                blockAndPatch(clientIp, "RULE_SCANNER_BURST",
                        "404/401 burst detected (" + count + " reqs / " + BURST_WINDOW.toSeconds() + "s)");
                return true;
            }
        }

        return false;
    }

    private void blockAndPatch(String clientIp, String ruleId, String reason) {
        String blockKey = properties.getRedis().getKeyPrefix() + clientIp;
        redisTemplate.opsForValue().set(blockKey, ruleId + " | " + reason, properties.getRedis().getBlockTtl());
        log.warn("[Deterministic-WAF] 즉시 차단 완료! IP={}, Rule={}, 사유={}", clientIp, ruleId, reason);
        patchGenerator.generatePatch(clientIp, ruleId, reason);
    }
}