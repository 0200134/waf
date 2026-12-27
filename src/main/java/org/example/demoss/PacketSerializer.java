package org.example.demoss;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class PacketSerializer {

    private static final int MAX_HISTORY_PER_IP = 5;
    private static final int MAX_QUERY_LENGTH = 120;
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    // IP별 최근 요청 시퀀스 저장 (로컬 LLM에게 '문맥'을 주기 위한 슬라이딩 윈도우)
    private final Map<String, Deque<String>> ipHistory = new ConcurrentHashMap<>();

    /**
     * 단일 HTTP 요청/응답을 토큰 효율적인 자연어 한 줄로 직렬화합니다.
     * 예: [06:30:12] IP=1.2.3.4 | GET /admin/../.env?debug=1 | Status=404 | UA=python-requests/2.31 | 3ms
     */
    public String serialize(HttpServletRequest request, String clientIp, int statusCode, long durationMs) {
        String time = TIME_FMT.format(Instant.now());
        String method = request.getMethod();
        String uri = request.getRequestURI();
        String query = sanitizeQuery(request.getQueryString());
        String fullPath = query.isEmpty() ? uri : uri + "?" + query;
        String ua = sanitizeUserAgent(request.getHeader("User-Agent"));

        String line = String.format("[%s] IP=%s | %s %s | Status=%d | UA=%s | %dms",
                time, clientIp, method, fullPath, statusCode, ua, durationMs);

        appendHistory(clientIp, line);
        return line;
    }

    /**
     * 특정 IP의 최근 요청 흐름(최대 5개)을 LLM 프롬프트용 대화 시퀀스로 반환합니다.
     */
    public String getRecentSequence(String clientIp) {
        Deque<String> history = ipHistory.get(clientIp);
        if (history == null || history.isEmpty()) {
            return "";
        }
        synchronized (history) {
            return String.join("\n", history);
        }
    }

    private void appendHistory(String ip, String line) {
        Deque<String> history = ipHistory.computeIfAbsent(ip, k -> new ArrayDeque<>(MAX_HISTORY_PER_IP));
        synchronized (history) {
            if (history.size() >= MAX_HISTORY_PER_IP) {
                history.pollFirst();
            }
            history.addLast(line);
        }
    }

    private String sanitizeQuery(String query) {
        if (query == null || query.isBlank()) {
            return "";
        }
        // 비밀번호·토큰 등 민감 파라미터 값 마스킹
        String masked = query.replaceAll("(?i)(password|passwd|pwd|token|secret)=[^&]*", "$1=***");
        if (masked.length() > MAX_QUERY_LENGTH) {
            return masked.substring(0, MAX_QUERY_LENGTH) + "...(truncated)";
        }
        return masked;
    }

    private String sanitizeUserAgent(String ua) {
        if (ua == null || ua.isBlank()) {
            return "NONE";
        }
        return ua.length() > 60 ? ua.substring(0, 60) + "..." : ua;
    }
}