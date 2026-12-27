package org.example.demoss;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;
import org.springframework.data.redis.core.StringRedisTemplate;

@AutoConfiguration
@EnableConfigurationProperties(WafProperties.class)
public class WafAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public DeterministicPatchGenerator deterministicPatchGenerator(WafProperties properties) {
        return new DeterministicPatchGenerator(properties);
    }

    @Bean
    @ConditionalOnMissingBean
    public DeterministicRuleEngine deterministicRuleEngine(
            WafProperties properties,
            StringRedisTemplate redisTemplate,
            DeterministicPatchGenerator patchGenerator) {
        return new DeterministicRuleEngine(properties, redisTemplate, patchGenerator);
    }

    @Bean
    public FilterRegistrationBean<WafIpBlockFilter> wafIpBlockFilterRegistration(
            WafProperties properties,
            StringRedisTemplate redisTemplate,
            DeterministicRuleEngine ruleEngine) {
        FilterRegistrationBean<WafIpBlockFilter> registration = new FilterRegistrationBean<>();
        registration.setFilter(new WafIpBlockFilter(properties, redisTemplate, ruleEngine));
        registration.addUrlPatterns("/*");
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        return registration;
    }
}