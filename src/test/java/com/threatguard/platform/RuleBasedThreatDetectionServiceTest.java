package com.threatguard.platform;

import com.threatguard.platform.dto.ParsedEmailData;
import com.threatguard.platform.dto.ThreatAssessment;
import com.threatguard.platform.entity.ThreatLevel;
import com.threatguard.platform.service.EmailParsingService;
import com.threatguard.platform.service.RuleBasedThreatDetectionService;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuleBasedThreatDetectionServiceTest {

    private final EmailParsingService parsingService = new EmailParsingService(5 * 1024 * 1024L);
    private final RuleBasedThreatDetectionService detectionService = new RuleBasedThreatDetectionService();

    @Test
    void classifiesSafeCollegeNoticeAsSafe() throws Exception {
        ParsedEmailData parsed = parseSample("safe_college_notice.eml");
        ThreatAssessment assessment = detectionService.analyze(parsed);

        assertEquals(ThreatLevel.SAFE, assessment.threatLevel());
        assertTrue(assessment.threatScore() < 25, "Expected SAFE score < 25 but got " + assessment.threatScore());
        assertFalse(assessment.reasons().isEmpty());
    }

    @Test
    void classifiesDeliveryAlertAsSuspicious() throws Exception {
        ParsedEmailData parsed = parseSample("suspicious_delivery_alert.eml");
        ThreatAssessment assessment = detectionService.analyze(parsed);

        assertEquals(ThreatLevel.SUSPICIOUS, assessment.threatLevel());
        assertTrue(assessment.threatScore() >= 25 && assessment.threatScore() < 55,
            "Expected SUSPICIOUS score in [25, 54] but got " + assessment.threatScore());
        assertTrue(assessment.matchedIndicators().contains("url-shortener:bit.ly"));
    }

    @Test
    void classifiesBankPhishingAsMalicious() throws Exception {
        ParsedEmailData parsed = parseSample("malicious_phishing_bank.eml");
        ThreatAssessment assessment = detectionService.analyze(parsed);

        assertEquals(ThreatLevel.MALICIOUS, assessment.threatLevel());
        assertTrue(assessment.threatScore() >= 55, "Expected MALICIOUS score >= 55 but got " + assessment.threatScore());
        assertTrue(assessment.matchedIndicators().contains("reply-to-domain-mismatch"));
        assertTrue(assessment.matchedIndicators().contains("risky-tld:.xyz"));
    }

    @Test
    void classifiesCredentialHarvestAsMalicious() throws Exception {
        ParsedEmailData parsed = parseSample("malicious_credential_harvest.eml");
        ThreatAssessment assessment = detectionService.analyze(parsed);

        assertEquals(ThreatLevel.MALICIOUS, assessment.threatLevel());
        assertTrue(assessment.matchedIndicators().contains("ip-based-url"));
        assertTrue(assessment.matchedIndicators().contains("url-at-symbol-obfuscation"));
    }

    private ParsedEmailData parseSample(String fileName) throws Exception {
        Path path = Path.of("sample-emails", fileName);
        byte[] bytes = Files.readAllBytes(path);
        return parsingService.parseRawBytes(fileName, bytes.length, bytes);
    }
}
