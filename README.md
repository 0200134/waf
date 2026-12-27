# demoss
[![](https://jitpack.io/v/0200134/waf.svg)](https://jitpack.io/#0200134/waf)
```markdown
# Spring Boot Deterministic WAF Starter

A lightweight, **100% deterministic Web Application Firewall (WAF)** starter for Spring Boot with **~1ms Redis Fast Path blocking** and **automated `.patch` generation**.

Built for production reliability: zero LLM latency or false-positive black-box risk on live traffic, with optional asynchronous AI patch generation on the roadmap.

---

## Architecture

1. **Fast Path (~1ms):** Checks incoming client IPs against Redis at `Ordered.HIGHEST_PRECEDENCE`. Blocked IPs immediately receive `403 Forbidden`.
2. **Deterministic Rule Engine:** Inspects URIs, query strings, and response statuses using:
   - **Signature Rules:** Instant detection for `.env` / `.git` scans, Path Traversal (`../`, `/etc/passwd`), and SQL Injection patterns.
   - **Behavioral Burst Detection:** Redis-backed sliding counter that blocks scanners triggering `404`/`401` bursts (default: 5 reqs / 10s).
3. **Auto-Patch Generation:** Automatically outputs verified unified `.patch` files into `waf-patches/` mapped to the triggered rule ID (with async local LLM patch customization planned for Pro/Hybrid mode).

---

## Quick Start (JitPack)

### 1. Add JitPack Repository (`build.gradle`)
```groovy
repositories {
    mavenCentral()
    maven { url '[https://jitpack.io](https://jitpack.io)' }
}

dependencies {
    implementation 'com.github.0200134:demoss:v0.1.0'
}

```

### 2. Configure `application.properties`

```properties
# Redis connection
spring.data.redis.host=localhost
spring.data.redis.port=6379

# WAF settings
waf.redis.key-prefix=waf:block:
waf.redis.block-ttl=10m
waf.ai.patch-output-dir=waf-patches

```

---

## Verification

Run your Spring Boot application with Redis, then test with `curl`:

```bash
# 1st request: Triggers RULE_DOTFILE_SCAN -> blocks IP in Redis & generates waf-patches/*.patch
curl -i http://localhost:8080/.env

# 2nd request: Immediately rejected by Redis Fast Path (~1ms)
curl -i http://localhost:8080/

```

**Expected Response (2nd request):**

```http
HTTP/1.1 403 Forbidden
Content-Type: application/json;charset=UTF-8

{"error":"Blocked by Deterministic-WAF","ip":"127.0.0.1"}

```

Check the generated security patch:

```bash
ls -la waf-patches/

```

---

## Roadmap

* [x] Redis Fast Path (`OncePerRequestFilter`)
* [x] Deterministic Signature & 404/401 Burst Engine
* [x] Verified Template `.patch` Generator
* [x] JitPack Starter Packaging
* [ ] Async Local LLM (Ollama) Custom Patch Generator with Template Fallback
* [ ] Automated GitHub PR Creation for Security Patches

## License

MIT License
