package org.example.demoss;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

public class WafIpBlockFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(WafIpBlockFilter.class);

    private final WafProperties properties;
    private final StringRedisTemplate redisTemplate;
    private final DeterministicRuleEngine ruleEngine;

    public WafIpBlockFilter(WafProperties properties,
                            StringRedisTemplate redisTemplate,
                            DeterministicRuleEngine ruleEngine) {
        this.properties = properties;
        this.redisTemplate = redisTemplate;
        this.ruleEngine = ruleEngine;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String clientIp = resolveClientIp(request);
        String blockKey = properties.getRedis().getKeyPrefix() + clientIp;

        // 1. Fast Path: Redis 차단 여부 확인 (1ms 컷)
        String blockReason = redisTemplate.opsForValue().get(blockKey);
        if (blockReason != null) {
            log.warn("[Deterministic-WAF FastPath] 차단된 IP 요청 거부 -> IP={}, 사유={}", clientIp, blockReason);
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write("{\"error\":\"Blocked by Deterministic-WAF\",\"ip\":\"" + clientIp + "\"}");
            return;
        }

        // 2. 정상 요청 진행 후 결정론적 룰 엔진 검사
        try {
            filterChain.doFilter(request, response);
        } finally {
            ruleEngine.inspectAndBlock(
                    clientIp,
                    request.getRequestURI(),
                    request.getQueryString(),
                    response.getStatus()
            );
        }
    }

    private String resolveClientIp(HttpServletRequest request) {
        String xff = request.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            return xff.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
}