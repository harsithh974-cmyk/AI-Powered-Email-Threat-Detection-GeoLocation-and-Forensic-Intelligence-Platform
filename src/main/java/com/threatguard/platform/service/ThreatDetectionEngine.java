package com.threatguard.platform.service;

import com.threatguard.platform.dto.ParsedEmailData;
import com.threatguard.platform.dto.ThreatAssessment;

/**
 * Module 3 Strategy Interface for Email Threat Detection.
 *
 * Current Phase 1 implementation: {@link RuleBasedThreatDetectionService}
 * Future Phase 2+ extension point: A TF-IDF + Naive Bayes ML implementation
 * can implement this exact interface and be plugged into Spring DI cleanly
 * without modifying controllers, database entities, or frontend code.
 */
public interface ThreatDetectionEngine {

    /**
     * Analyzes parsed email data and returns a 3-class verdict with human-readable reasons.
     */
    ThreatAssessment analyze(ParsedEmailData emailData);
}
