package com.threatguard.platform;

import com.threatguard.platform.dto.ParsedEmailData;
import com.threatguard.platform.service.EmailParsingService;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockMultipartFile;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EmailParsingServiceTest {

    private final EmailParsingService parsingService = new EmailParsingService(5 * 1024 * 1024L);

    @Test
    void parsesSafeCollegeNoticeEml() throws Exception {
        byte[] bytes = Files.readAllBytes(Path.of("sample-emails/safe_college_notice.eml"));
        MockMultipartFile file = new MockMultipartFile(
            "file", "safe_college_notice.eml", "message/rfc822", bytes
        );

        ParsedEmailData parsed = parsingService.parseUploadedFile(file);

        assertEquals("safe_college_notice.eml", parsed.fileName());
        assertTrue(parsed.sender().contains("coordinator@college.example"));
        assertTrue(parsed.receiver().contains("students-it3@college.example"));
        assertTrue(parsed.receiver().contains("office@college.example"));
        assertEquals("Project Review Meeting Schedule for Friday", parsed.subject());
        assertTrue(parsed.body().contains("Seminar Hall B"));
        assertTrue(parsed.rawHeaders().contains("MIME-Version: 1.0"));
        assertTrue(parsed.extractedUrls().contains("https://portal.college.example/reviews/schedule"));
    }

    @Test
    void parsesMultipartPhishingEmlAndExtractsUrls() throws Exception {
        byte[] bytes = Files.readAllBytes(Path.of("sample-emails/malicious_phishing_bank.eml"));
        MockMultipartFile file = new MockMultipartFile(
            "file", "malicious_phishing_bank.eml", "message/rfc822", bytes
        );

        ParsedEmailData parsed = parsingService.parseUploadedFile(file);

        assertTrue(parsed.sender().contains("security@bank-update.example"));
        assertTrue(parsed.subject().contains("URGENT ACTION REQUIRED"));
        assertTrue(parsed.rawHeaders().contains("Reply-To:"));
        assertTrue(parsed.extractedUrls().contains("http://secure-login-check.xyz/verify/account"));
        assertFalse(parsed.body().isBlank());
    }

    @Test
    void rejectsNonEmlFileExtension() {
        MockMultipartFile badFile = new MockMultipartFile(
            "file", "notes.txt", "text/plain", "From: a@b.com\nSubject: Hi\n\nBody".getBytes(StandardCharsets.UTF_8)
        );
        IllegalArgumentException ex = assertThrows(
            IllegalArgumentException.class,
            () -> parsingService.parseUploadedFile(badFile)
        );
        assertTrue(ex.getMessage().contains(".eml"));
    }

    @Test
    void rejectsEmptyOrNonEmailContent() {
        MockMultipartFile empty = new MockMultipartFile("file", "empty.eml", "message/rfc822", new byte[0]);
        assertThrows(IllegalArgumentException.class, () -> parsingService.parseUploadedFile(empty));

        MockMultipartFile garbage = new MockMultipartFile(
            "file", "fake.eml", "message/rfc822", "just some random text without headers".getBytes(StandardCharsets.UTF_8)
        );
        assertThrows(IllegalArgumentException.class, () -> parsingService.parseUploadedFile(garbage));
    }

    @Test
    void rejectsOversizedFile() {
        EmailParsingService smallLimitService = new EmailParsingService(100L);
        byte[] bigBytes = ("From: a@example.com\nTo: b@example.com\nSubject: Test\n\n" + "x".repeat(200))
            .getBytes(StandardCharsets.UTF_8);
        MockMultipartFile file = new MockMultipartFile("file", "big.eml", "message/rfc822", bigBytes);
        assertThrows(IllegalArgumentException.class, () -> smallLimitService.parseUploadedFile(file));
    }
}
