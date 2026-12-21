package com.threatguard.platform.dto;

import com.threatguard.platform.entity.ThreatLevel;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Complete JSON payload returned to the dashboard after analyzing or viewing an email.
 */
public record EmailAnalysisResponse(
    Long id,
    String fileName,
    long fileSizeBytes,
    String sender,
    String receiver,
    String subject,
    String emailDate,
    String body,
    String rawHeaders,
    List<String> extractedUrls,
    ThreatLevel threatLevel,
    int threatScore,
    String detectorName,
    List<String> reasons,
    List<String> matchedIndicators,
    LocalDateTime analyzedAt
) {
}
