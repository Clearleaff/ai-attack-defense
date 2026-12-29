package com.clearleaff.security.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Instant;
import java.util.Deque;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class CorrelationAndQuotaFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(CorrelationAndQuotaFilter.class);
    private static final Pattern SAFE_CORR_ID = Pattern.compile("^[A-Za-z0-9._-]{8,64}$");

    private final int userLimit;
    private final int orgLimit;
    private final long maxBodyBytes;
    private final Map<String, Deque<Long>> userBuckets = new ConcurrentHashMap<>();
    private final Map<String, Deque<Long>> orgBuckets = new ConcurrentHashMap<>();

    public CorrelationAndQuotaFilter(
            @Value("${app.security.user-rpm-limit:30}") int userLimit,
            @Value("${app.security.org-rpm-limit:60}") int orgLimit,
            @Value("${app.security.max-body-bytes:262144}") long maxBodyBytes) {
        this.userLimit = userLimit;
        this.orgLimit = orgLimit;
        this.maxBodyBytes = maxBodyBytes;
    }

    public static String redactSensitive(String input) {
        if (input == null || input.isBlank()) {
            return "[EMPTY]";
        }
        return "[REDACTED]";
    }

    public void resetBuckets() {
        userBuckets.clear();
        orgBuckets.clear();
    }

    private boolean consume(Deque<Long> bucket, int limit, long nowMs) {
        long cutoff = nowMs - 60_000L;
        synchronized (bucket) {
            while (!bucket.isEmpty() && bucket.peekFirst() <= cutoff) {
                bucket.pollFirst();
            }
            if (bucket.size() >= limit) {
                return false;
            }
            bucket.addLast(nowMs);
            return true;
        }
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        String rawCid = request.getHeader("X-Correlation-ID");
        String cid = (rawCid != null && SAFE_CORR_ID.matcher(rawCid).matches())
                ? rawCid
                : UUID.randomUUID().toString();
        response.setHeader("X-Correlation-ID", cid);
        MDC.put("corrId", cid);

        try {
            long contentLength = request.getContentLengthLong();
            if (contentLength > maxBodyBytes) {
                response.setStatus(HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE);
                response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                response.getWriter().write("{\"error\":\"payload_too_large\"}");
                return;
            }

            Authentication auth = SecurityContextHolder.getContext().getAuthentication();
            if (auth != null && auth.getPrincipal() instanceof Jwt jwt) {
                String userId = jwt.getSubject();
                String tenantId = jwt.getClaimAsString("tenant_id");
                long now = Instant.now().toEpochMilli();
                if (userId != null && !consume(userBuckets.computeIfAbsent(userId, k -> new ConcurrentLinkedDeque<>()), userLimit, now)) {
                    response.setStatus(429);
                    response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                    response.getWriter().write("{\"error\":\"account_rate_limit_exceeded\"}");
                    return;
                }
                if (tenantId != null && !consume(orgBuckets.computeIfAbsent(tenantId, k -> new ConcurrentLinkedDeque<>()), orgLimit, now)) {
                    response.setStatus(429);
                    response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                    response.getWriter().write("{\"error\":\"organization_quota_exceeded\"}");
                    return;
                }
            }

            filterChain.doFilter(request, response);
        } finally {
            String authHeader = request.getHeader("Authorization");
            log.info(
                    "access corr_id={} method={} path={} status={} auth={}",
                    cid,
                    request.getMethod(),
                    request.getRequestURI(),
                    response.getStatus(),
                    redactSensitive(authHeader));
            MDC.clear();
        }
    }
}
