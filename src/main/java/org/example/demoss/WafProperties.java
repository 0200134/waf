package org.example.demoss;

import org.springframework.boot.context.properties.ConfigurationProperties;
import java.time.Duration;

@ConfigurationProperties(prefix = "ai.waf")
public class WafProperties {

    /** WAF 활성화 여부 (기본값: true) */
    private boolean enabled = true;

    /** Fast Path: Redis 실시간 IP 차단 설정 */
    private final RedisConfig redis = new RedisConfig();

    /** Slow Path: 로컬 LLM(Ollama) 자연어 분석 및 패치 생성 설정 */
    private final AiConfig ai = new AiConfig();

    /** 기본 보안 헤더 및 서버 정보 은닉 설정 */
    private final SecurityHeaderConfig headers = new SecurityHeaderConfig();

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public RedisConfig getRedis() { return redis; }
    public AiConfig getAi() { return ai; }
    public SecurityHeaderConfig getHeaders() { return headers; }

    public static class RedisConfig {
        /** 블랙리스트 키 접두사 */
        private String keyPrefix = "aiwaf:block:ip:";
        /** 차단 유지 시간 (기본 30분) */
        private Duration blockTtl = Duration.ofMinutes(30);
        /** Redis 장애 시 트래픽 통과 여부 (true: 서비스 중단 방지, false: 엄격 차단) */
        private boolean failOpen = true;

        public String getKeyPrefix() { return keyPrefix; }
        public void setKeyPrefix(String keyPrefix) { this.keyPrefix = keyPrefix; }
        public Duration getBlockTtl() { return blockTtl; }
        public void setBlockTtl(Duration blockTtl) { this.blockTtl = blockTtl; }
        public boolean isFailOpen() { return failOpen; }
        public void setFailOpen(boolean failOpen) { this.failOpen = failOpen; }
    }

    public static class AiConfig {
        /** 비동기 AI 분석 활성화 여부 */
        private boolean enabled = true;
        /** 로컬 Ollama API 엔드포인트 */
        private String ollamaUrl = "http://localhost:11434";
        /** 사용할 로컬 모델명 */
        private String model = "qwen2.5-coder:7b";
        /** 생성된 git patch 파일 저장 경로 */
        private String patchOutputDir = "./waf-patches";

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getOllamaUrl() { return ollamaUrl; }
        public void setOllamaUrl(String ollamaUrl) { this.ollamaUrl = ollamaUrl; }
        public String getModel() { return model; }
        public void setModel(String model) { this.model = model; }
        public String getPatchOutputDir() { return patchOutputDir; }
        public void setPatchOutputDir(String patchOutputDir) { this.patchOutputDir = patchOutputDir; }
    }

    public static class SecurityHeaderConfig {
        /** 기본 보안 헤더(X-Content-Type-Options 등) 자동 주입 */
        private boolean enabled = true;
        /** Server / X-Powered-By 헤더 은닉 */
        private boolean hideServerInfo = true;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public boolean isHideServerInfo() { return hideServerInfo; }
        public void setHideServerInfo(boolean hideServerInfo) { this.hideServerInfo = hideServerInfo; }
    }
}