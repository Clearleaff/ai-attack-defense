package com.clearleaff.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.clearleaff.security.filter.CorrelationAndQuotaFilter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
    "APP_JWT_SECRET=synthetic-spring-test-key-minimum-32bytes",
    "app.security.user-rpm-limit=2",
    "app.security.org-rpm-limit=5",
    "app.security.max-body-bytes=1024"
})
class SecurityControlsTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private CorrelationAndQuotaFilter filter;

    @BeforeEach
    void resetQuotas() {
        filter.resetBuckets();
    }

    @Test
    void unauthenticatedIsRejected() throws Exception {
        mockMvc.perform(get("/api/v1/records/rec-101")).andExpect(status().isUnauthorized());
    }

    @Test
    void authorizedTenantSucceedsAndCrossTenantBolaDenied() throws Exception {
        mockMvc.perform(get("/api/v1/records/rec-101")
                        .with(jwt().jwt(j -> j.subject("user-alpha").claim("tenant_id", "tenant-alpha"))))
                .andExpect(status().isOk())
                .andExpect(header().exists("X-Correlation-ID"))
                .andExpect(jsonPath("$.tenantId").value("tenant-alpha"));

        mockMvc.perform(get("/api/v1/records/rec-202")
                        .with(jwt().jwt(j -> j.subject("user-alpha").claim("tenant_id", "tenant-alpha"))))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("cross_tenant_denied"));
    }

    @Test
    void accountRateLimitEnforced() throws Exception {
        var tok = jwt().jwt(j -> j.subject("rate-user").claim("tenant_id", "tenant-alpha"));
        mockMvc.perform(get("/api/v1/records/rec-101").with(tok)).andExpect(status().isOk());
        mockMvc.perform(get("/api/v1/records/rec-101").with(tok)).andExpect(status().isOk());
        mockMvc.perform(get("/api/v1/records/rec-101").with(tok)).andExpect(status().isTooManyRequests());
    }

    @Test
    void idempotencyValidationAndRedactionWork() throws Exception {
        var tok = jwt().jwt(j -> j.subject("export-user").claim("tenant_id", "tenant-alpha"));
        mockMvc.perform(post("/api/v1/exports")
                        .with(tok)
                        .header("Idempotency-Key", "idem-key-1234")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dataset\":\"audit_events\",\"maxRows\":25}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.replayed").value(false));

        mockMvc.perform(post("/api/v1/exports")
                        .with(tok)
                        .header("Idempotency-Key", "idem-key-1234")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dataset\":\"audit_events\",\"maxRows\":25}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.replayed").value(true));

        var validatorUser = jwt().jwt(j -> j.subject("validation-user").claim("tenant_id", "tenant-alpha"));
        mockMvc.perform(post("/api/v1/exports")
                        .with(validatorUser)
                        .header("Idempotency-Key", "idem-key-9999")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dataset\":\"BAD!\",\"maxRows\":99999}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("validation_failed"));

        assertEquals("[REDACTED]", CorrelationAndQuotaFilter.redactSensitive("Bearer test.jwt.token"));
    }
}
