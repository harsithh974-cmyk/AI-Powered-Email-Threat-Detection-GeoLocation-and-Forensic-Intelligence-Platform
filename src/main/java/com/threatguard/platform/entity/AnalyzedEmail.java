package com.threatguard.platform.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.Lob;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;

import java.time.LocalDateTime;

/**
 * Modules 2 & 3: Stores parsed .eml metadata, raw headers, extracted URLs,
 * and threat detection results associated with the uploading user.
 */
@Entity
@Table(name = "analyzed_emails")
public class AnalyzedEmail {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "file_name", nullable = false, length = 255)
    private String fileName;

    @Column(name = "file_size_bytes", nullable = false)
    private long fileSizeBytes;

    @Column(name = "sender", length = 500)
    private String sender;

    @Lob
    @Column(name = "receiver", columnDefinition = "TEXT")
    private String receiver;

    @Column(name = "subject", length = 1000)
    private String subject;

    @Column(name = "email_date", length = 120)
    private String emailDate;

    @Lob
    @Column(name = "email_body", columnDefinition = "LONGTEXT")
    private String emailBody;

    @Lob
    @Column(name = "raw_headers", columnDefinition = "LONGTEXT")
    private String rawHeaders;

    @Lob
    @Column(name = "extracted_urls_json", columnDefinition = "LONGTEXT")
    private String extractedUrlsJson;

    @Enumerated(EnumType.STRING)
    @Column(name = "threat_level", nullable = false, length = 20)
    private ThreatLevel threatLevel;

    @Column(name = "threat_score", nullable = false)
    private int threatScore;

    @Column(name = "detector_name", nullable = false, length = 100)
    private String detectorName;

    @Lob
    @Column(name = "detection_reasons_json", columnDefinition = "LONGTEXT")
    private String detectionReasonsJson;

    @Lob
    @Column(name = "matched_indicators_json", columnDefinition = "LONGTEXT")
    private String matchedIndicatorsJson;

    @Column(name = "analyzed_at", nullable = false, updatable = false)
    private LocalDateTime analyzedAt;

    public AnalyzedEmail() {
    }

    @PrePersist
    void onCreate() {
        if (this.analyzedAt == null) {
            this.analyzedAt = LocalDateTime.now();
        }
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public User getUser() {
        return user;
    }

    public void setUser(User user) {
        this.user = user;
    }

    public String getFileName() {
        return fileName;
    }

    public void setFileName(String fileName) {
        this.fileName = fileName;
    }

    public long getFileSizeBytes() {
        return fileSizeBytes;
    }

    public void setFileSizeBytes(long fileSizeBytes) {
        this.fileSizeBytes = fileSizeBytes;
    }

    public String getSender() {
        return sender;
    }

    public void setSender(String sender) {
        this.sender = sender;
    }

    public String getReceiver() {
        return receiver;
    }

    public void setReceiver(String receiver) {
        this.receiver = receiver;
    }

    public String getSubject() {
        return subject;
    }

    public void setSubject(String subject) {
        this.subject = subject;
    }

    public String getEmailDate() {
        return emailDate;
    }

    public void setEmailDate(String emailDate) {
        this.emailDate = emailDate;
    }

    public String getEmailBody() {
        return emailBody;
    }

    public void setEmailBody(String emailBody) {
        this.emailBody = emailBody;
    }

    public String getRawHeaders() {
        return rawHeaders;
    }

    public void setRawHeaders(String rawHeaders) {
        this.rawHeaders = rawHeaders;
    }

    public String getExtractedUrlsJson() {
        return extractedUrlsJson;
    }

    public void setExtractedUrlsJson(String extractedUrlsJson) {
        this.extractedUrlsJson = extractedUrlsJson;
    }

    public ThreatLevel getThreatLevel() {
        return threatLevel;
    }

    public void setThreatLevel(ThreatLevel threatLevel) {
        this.threatLevel = threatLevel;
    }

    public int getThreatScore() {
        return threatScore;
    }

    public void setThreatScore(int threatScore) {
        this.threatScore = threatScore;
    }

    public String getDetectorName() {
        return detectorName;
    }

    public void setDetectorName(String detectorName) {
        this.detectorName = detectorName;
    }

    public String getDetectionReasonsJson() {
        return detectionReasonsJson;
    }

    public void setDetectionReasonsJson(String detectionReasonsJson) {
        this.detectionReasonsJson = detectionReasonsJson;
    }

    public String getMatchedIndicatorsJson() {
        return matchedIndicatorsJson;
    }

    public void setMatchedIndicatorsJson(String matchedIndicatorsJson) {
        this.matchedIndicatorsJson = matchedIndicatorsJson;
    }

    public LocalDateTime getAnalyzedAt() {
        return analyzedAt;
    }

    public void setAnalyzedAt(LocalDateTime analyzedAt) {
        this.analyzedAt = analyzedAt;
    }
}
