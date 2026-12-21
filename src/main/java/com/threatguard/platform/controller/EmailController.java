package com.threatguard.platform.controller;

import com.threatguard.platform.dto.EmailAnalysisResponse;
import com.threatguard.platform.dto.EmailSummaryResponse;
import com.threatguard.platform.service.EmailAnalysisService;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.util.List;
import java.util.Map;

/**
 * Modules 2 & 3 REST Controller:
 * Upload & parse .eml files, run threat detection, and manage the user's scan history.
 */
@RestController
@RequestMapping("/api/emails")
public class EmailController {

    private final EmailAnalysisService analysisService;

    public EmailController(EmailAnalysisService analysisService) {
        this.analysisService = analysisService;
    }

    @PostMapping(value = "/analyze", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<EmailAnalysisResponse> analyzeEmail(
        @RequestParam("file") MultipartFile file,
        Authentication authentication
    ) {
        EmailAnalysisResponse result = analysisService.analyzeAndSave(file, authentication.getName());
        return ResponseEntity.status(HttpStatus.CREATED).body(result);
    }

    @GetMapping
    public ResponseEntity<List<EmailSummaryResponse>> listHistory(Authentication authentication) {
        return ResponseEntity.ok(analysisService.getHistoryForUser(authentication.getName()));
    }

    @GetMapping("/{id}")
    public ResponseEntity<EmailAnalysisResponse> getDetail(
        @PathVariable("id") Long id,
        Authentication authentication
    ) {
        return ResponseEntity.ok(analysisService.getDetailForUser(id, authentication.getName()));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Map<String, String>> deleteEmail(
        @PathVariable("id") Long id,
        Authentication authentication
    ) {
        analysisService.deleteForUser(id, authentication.getName());
        return ResponseEntity.ok(Map.of("message", "Scan record deleted successfully."));
    }
}
