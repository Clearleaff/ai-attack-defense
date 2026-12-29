package com.clearleaff.security.controller;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/v1")
public class RecordController {

    public record SyntheticRecord(String recordId, String tenantId, String title) {}

    public record ExportRequest(
            @NotBlank @Pattern(regexp = "^[a-z0-9_-]{3,32}$") String dataset,
            @Min(1) @Max(500) int maxRows) {}

    private static final Map<String, SyntheticRecord> RECORDS = Map.of(
            "rec-101", new SyntheticRecord("rec-101", "tenant-alpha", "Synthetic Invoice Alpha-101"),
            "rec-202", new SyntheticRecord("rec-202", "tenant-beta", "Synthetic Payroll Beta-202"));

    private final Map<String, Map<String, Object>> idempotencyStore = new ConcurrentHashMap<>();

    @GetMapping("/records/{recordId}")
    public SyntheticRecord getRecord(@PathVariable String recordId, @AuthenticationPrincipal Jwt jwt) {
        SyntheticRecord rec = RECORDS.get(recordId);
        if (rec == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "record_not_found");
        }
        String callerTenant = jwt.getClaimAsString("tenant_id");
        if (!rec.tenantId().equals(callerTenant)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "cross_tenant_denied");
        }
        return rec;
    }

    @PostMapping("/exports")
    public ResponseEntity<Map<String, Object>> createExport(
            @Valid @RequestBody ExportRequest req,
            @RequestHeader(value = "Idempotency-Key", required = false) String idempotencyKey,
            @AuthenticationPrincipal Jwt jwt) {
        String tenantId = jwt.getClaimAsString("tenant_id");
        if (idempotencyKey == null || idempotencyKey.length() < 8) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "idempotency_key_required");
        }
        String cacheKey = tenantId + ":" + idempotencyKey;
        Map<String, Object> existing = idempotencyStore.get(cacheKey);
        if (existing != null) {
            return ResponseEntity.ok(Map.of(
                    "exportId", existing.get("exportId"),
                    "tenantId", tenantId,
                    "dataset", existing.get("dataset"),
                    "replayed", true));
        }
        Map<String, Object> created = Map.of(
                "exportId", "exp-" + UUID.randomUUID().toString().substring(0, 8),
                "tenantId", tenantId,
                "dataset", req.dataset(),
                "replayed", false);
        idempotencyStore.put(cacheKey, created);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }
}
