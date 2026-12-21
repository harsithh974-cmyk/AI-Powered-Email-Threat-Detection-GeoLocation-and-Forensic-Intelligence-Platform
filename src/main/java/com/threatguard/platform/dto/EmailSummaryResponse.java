package com.threatguard.platform.dto;

import com.threatguard.platform.entity.ThreatLevel;

import java.time.LocalDateTime;

/**
 * Compact row used to render the user's scan history table on the dashboard.
 */
public record EmailSummaryResponse(
    Long id,
    String fileName,
    String sender,
    String subject,
    ThreatLevel threatLevel,
    int threatScore,
    String detectorName,
    LocalDateTime analyzedAt
) {
}
