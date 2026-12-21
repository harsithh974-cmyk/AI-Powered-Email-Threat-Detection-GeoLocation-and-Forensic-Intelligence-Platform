package com.threatguard.platform.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.threatguard.platform.dto.EmailAnalysisResponse;
import com.threatguard.platform.dto.EmailSummaryResponse;
import com.threatguard.platform.dto.ParsedEmailData;
import com.threatguard.platform.dto.ThreatAssessment;
import com.threatguard.platform.entity.AnalyzedEmail;
import com.threatguard.platform.entity.User;
import com.threatguard.platform.repository.AnalyzedEmailRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

import java.util.Collections;
import java.util.List;
import java.util.NoSuchElementException;

/**
 * Orchestrates Module 2 (parsing) -> Module 3 (threat detection) -> MySQL persistence.
 */
@Service
public class EmailAnalysisService {

    private static final TypeReference<List<String>> STRING_LIST_TYPE = new TypeReference<>() {};

    private final EmailParsingService parsingService;
    private final ThreatDetectionEngine threatDetectionEngine;
    private final AnalyzedEmailRepository emailRepository;
    private final AuthService authService;
    private final ObjectMapper objectMapper;

    public EmailAnalysisService(
        EmailParsingService parsingService,
        ThreatDetectionEngine threatDetectionEngine,
        AnalyzedEmailRepository emailRepository,
        AuthService authService,
        ObjectMapper objectMapper
    ) {
        this.parsingService = parsingService;
        this.threatDetectionEngine = threatDetectionEngine;
        this.emailRepository = emailRepository;
        this.authService = authService;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public EmailAnalysisResponse analyzeAndSave(MultipartFile file, String userEmail) {
        User user = authService.findByEmail(userEmail);

        // Module 2: Validate & Parse .eml
        ParsedEmailData parsed = parsingService.parseUploadedFile(file);

        // Module 3: Evaluate extracted email content
        ThreatAssessment assessment = threatDetectionEngine.analyze(parsed);

        AnalyzedEmail entity = new AnalyzedEmail();
        entity.setUser(user);
        entity.setFileName(parsed.fileName());
        entity.setFileSizeBytes(parsed.fileSizeBytes());
        entity.setSender(truncate(parsed.sender(), 500));
        entity.setReceiver(parsed.receiver());
        entity.setSubject(truncate(parsed.subject(), 1000));
        entity.setEmailDate(truncate(parsed.emailDate(), 120));
        entity.setEmailBody(parsed.body());
        entity.setRawHeaders(parsed.rawHeaders());
        entity.setExtractedUrlsJson(toJson(parsed.extractedUrls()));
        entity.setThreatLevel(assessment.threatLevel());
        entity.setThreatScore(assessment.threatScore());
        entity.setDetectorName(assessment.detectorName());
        entity.setDetectionReasonsJson(toJson(assessment.reasons()));
        entity.setMatchedIndicatorsJson(toJson(assessment.matchedIndicators()));

        AnalyzedEmail saved = emailRepository.save(entity);
        return toDetailResponse(saved);
    }

    @Transactional(readOnly = true)
    public List<EmailSummaryResponse> getHistoryForUser(String userEmail) {
        User user = authService.findByEmail(userEmail);
        return emailRepository.findByUserIdOrderByAnalyzedAtDesc(user.getId())
            .stream()
            .map(e -> new EmailSummaryResponse(
                e.getId(),
                e.getFileName(),
                e.getSender(),
                e.getSubject(),
                e.getThreatLevel(),
                e.getThreatScore(),
                e.getDetectorName(),
                e.getAnalyzedAt()
            ))
            .toList();
    }

    @Transactional(readOnly = true)
    public EmailAnalysisResponse getDetailForUser(Long emailId, String userEmail) {
        User user = authService.findByEmail(userEmail);
        AnalyzedEmail entity = emailRepository.findByIdAndUserId(emailId, user.getId())
            .orElseThrow(() -> new NoSuchElementException("Analyzed email record not found."));
        return toDetailResponse(entity);
    }

    @Transactional
    public void deleteForUser(Long emailId, String userEmail) {
        User user = authService.findByEmail(userEmail);
        AnalyzedEmail entity = emailRepository.findByIdAndUserId(emailId, user.getId())
            .orElseThrow(() -> new NoSuchElementException("Analyzed email record not found."));
        emailRepository.delete(entity);
    }

    private EmailAnalysisResponse toDetailResponse(AnalyzedEmail entity) {
        return new EmailAnalysisResponse(
            entity.getId(),
            entity.getFileName(),
            entity.getFileSizeBytes(),
            entity.getSender(),
            entity.getReceiver(),
            entity.getSubject(),
            entity.getEmailDate(),
            entity.getEmailBody(),
            entity.getRawHeaders(),
            fromJson(entity.getExtractedUrlsJson()),
            entity.getThreatLevel(),
            entity.getThreatScore(),
            entity.getDetectorName(),
            fromJson(entity.getDetectionReasonsJson()),
            fromJson(entity.getMatchedIndicatorsJson()),
            entity.getAnalyzedAt()
        );
    }

    private String toJson(List<String> values) {
        try {
            return objectMapper.writeValueAsString(values == null ? Collections.emptyList() : values);
        } catch (JsonProcessingException ex) {
            return "[]";
        }
    }

    private List<String> fromJson(String json) {
        if (json == null || json.isBlank()) {
            return Collections.emptyList();
        }
        try {
            return objectMapper.readValue(json, STRING_LIST_TYPE);
        } catch (JsonProcessingException ex) {
            return Collections.emptyList();
        }
    }

    private String truncate(String value, int maxLen) {
        if (value == null) {
            return "";
        }
        return value.length() <= maxLen ? value : value.substring(0, maxLen);
    }
}
