package com.threatguard.platform.dto;

import com.threatguard.platform.entity.ThreatLevel;

import java.util.List;

/**
 * Output contract returned by any Module 3 ThreatDetectionEngine implementation.
 * Keeping this independent allows plugging in TF-IDF + Naive Bayes seamlessly later.
 */
public record ThreatAssessment(
    ThreatLevel threatLevel,
    int threatScore,
    String detectorName,
    List<String> reasons,
    List<String> matchedIndicators
) {
}
