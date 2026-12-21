package com.threatguard.platform.dto;

import java.util.List;

/**
 * Structured output produced by Module 2 (.eml parsing via Jakarta Mail).
 */
public record ParsedEmailData(
    String fileName,
    long fileSizeBytes,
    String sender,
    String receiver,
    String subject,
    String emailDate,
    String body,
    String rawHeaders,
    List<String> extractedUrls
) {
}
