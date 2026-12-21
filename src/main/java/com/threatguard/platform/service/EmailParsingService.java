package com.threatguard.platform.service;

import com.threatguard.platform.dto.ParsedEmailData;
import jakarta.mail.Address;
import jakarta.mail.BodyPart;
import jakarta.mail.Header;
import jakarta.mail.Message;
import jakarta.mail.MessagingException;
import jakarta.mail.Multipart;
import jakarta.mail.Part;
import jakarta.mail.Session;
import jakarta.mail.internet.MimeMessage;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Module 2: Email Upload and Parsing Service.
 * Validates .eml uploads and parses metadata, body, raw headers, and URLs
 * using Jakarta Mail (Eclipse Angus Mail implementation).
 */
@Service
public class EmailParsingService {

    private static final int MAX_DEPTH = 10;

    private static final Pattern URL_PATTERN = Pattern.compile(
        "(?i)\\b((?:https?|hxxps?)://[\\w\\-._~:/?#\\[\\]@!$&'()*+,;=%]+|www\\.[\\w\\-]+\\.[\\w\\-._~:/?#\\[\\]@!$&'()*+,;=%]+)"
    );
    private static final Pattern HREF_PATTERN = Pattern.compile(
        "(?i)href\\s*=\\s*[\"']((?:https?|hxxps?)://[^\"'\\s>]+)[\"']"
    );
    private static final Pattern SCRIPT_STYLE_PATTERN = Pattern.compile(
        "(?is)<(script|style)[^>]*>.*?</\\1>"
    );
    private static final Pattern HTML_TAG_PATTERN = Pattern.compile("(?is)<[^>]+>");
    private static final Pattern BLOCK_BREAK_PATTERN = Pattern.compile("(?i)</?(p|div|br|li|tr|h[1-6])[^>]*>");

    private final long maxFileSizeBytes;

    public EmailParsingService(@Value("${app.upload.max-size-bytes:5242880}") long maxFileSizeBytes) {
        this.maxFileSizeBytes = maxFileSizeBytes;
    }

    /**
     * Validates an uploaded MultipartFile and parses it into structured email data.
     */
    public ParsedEmailData parseUploadedFile(MultipartFile file) {
        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("Please select a non-empty .eml file to upload.");
        }

        String originalName = sanitizeFileName(file.getOriginalFilename());
        if (!originalName.toLowerCase(Locale.ROOT).endsWith(".eml")) {
            throw new IllegalArgumentException("Invalid file type. Only .eml email files are supported.");
        }

        long size = file.getSize();
        if (size > maxFileSizeBytes) {
            long maxMb = Math.max(1, maxFileSizeBytes / (1024 * 1024));
            throw new IllegalArgumentException("File exceeds the maximum allowed size of " + maxMb + " MB.");
        }

        try {
            byte[] content = file.getBytes();
            return parseRawBytes(originalName, size, content);
        } catch (IOException ex) {
            throw new IllegalArgumentException("Could not read the uploaded .eml file. Please try again.");
        }
    }

    /**
     * Parses raw RFC 5322 .eml bytes using Jakarta Mail.
     */
    public ParsedEmailData parseRawBytes(String fileName, long fileSizeBytes, byte[] rawBytes) {
        if (rawBytes == null || rawBytes.length == 0) {
            throw new IllegalArgumentException("The uploaded .eml file is empty.");
        }

        String rawPreview = new String(rawBytes, 0, Math.min(rawBytes.length, 4096), StandardCharsets.UTF_8);
        if (!looksLikeEmail(rawPreview)) {
            throw new IllegalArgumentException(
                "The uploaded file does not appear to contain valid email headers (e.g., From:, To:, Subject:, or Received:)."
            );
        }

        Properties props = new Properties();
        Session session = Session.getInstance(props);

        try (InputStream is = new ByteArrayInputStream(rawBytes)) {
            MimeMessage message = new MimeMessage(session, is);

            String sender = formatAddresses(message.getFrom());
            String receiver = formatRecipients(message);
            String subject = safeText(message.getSubject(), "(No Subject)");
            String emailDate = safeText(message.getHeader("Date", null), "(Date Not Present)");
            String rawHeaders = extractRawHeaders(message);

            StringBuilder plainBuffer = new StringBuilder();
            StringBuilder htmlBuffer = new StringBuilder();
            extractBodyParts(message, plainBuffer, htmlBuffer, 0);

            String plainText = plainBuffer.toString().trim();
            String rawHtml = htmlBuffer.toString().trim();
            String readableBody;

            if (!plainText.isEmpty()) {
                readableBody = plainText;
            } else if (!rawHtml.isEmpty()) {
                readableBody = htmlToPlainText(rawHtml);
            } else {
                readableBody = "(No readable text body found in this email.)";
            }

            List<String> urls = extractUrls(plainText, rawHtml, subject);

            return new ParsedEmailData(
                fileName,
                fileSizeBytes,
                sender,
                receiver,
                subject,
                emailDate,
                readableBody,
                rawHeaders,
                urls
            );
        } catch (MessagingException | IOException ex) {
            throw new IllegalArgumentException("Failed to parse the .eml file: " + ex.getMessage());
        }
    }

    private boolean looksLikeEmail(String preview) {
        String lower = preview.toLowerCase(Locale.ROOT);
        return lower.contains("from:")
            || lower.contains("to:")
            || lower.contains("subject:")
            || lower.contains("received:")
            || lower.contains("return-path:")
            || lower.contains("mime-version:");
    }

    private String sanitizeFileName(String originalFilename) {
        if (originalFilename == null || originalFilename.isBlank()) {
            return "uploaded.eml";
        }
        String normalized = originalFilename.replace('\\', '/');
        int lastSlash = normalized.lastIndexOf('/');
        String baseName = lastSlash >= 0 ? normalized.substring(lastSlash + 1) : normalized;
        return baseName.trim().isEmpty() ? "uploaded.eml" : baseName.trim();
    }

    private String formatAddresses(Address[] addresses) {
        if (addresses == null || addresses.length == 0) {
            return "(Sender Not Present)";
        }
        return Arrays.stream(addresses)
            .map(Address::toString)
            .collect(Collectors.joining(", "));
    }

    private String formatRecipients(MimeMessage message) throws MessagingException {
        List<String> all = new ArrayList<>();
        addRecipients(message.getRecipients(Message.RecipientType.TO), all, "");
        addRecipients(message.getRecipients(Message.RecipientType.CC), all, "CC: ");
        return all.isEmpty() ? "(Receiver Not Present)" : String.join(", ", all);
    }

    private void addRecipients(Address[] addresses, List<String> target, String prefix) {
        if (addresses == null) {
            return;
        }
        for (Address address : addresses) {
            target.add(prefix + address.toString());
        }
    }

    private String extractRawHeaders(MimeMessage message) throws MessagingException {
        StringBuilder sb = new StringBuilder();
        Enumeration<Header> headers = message.getAllHeaders();
        while (headers.hasMoreElements()) {
            Header h = headers.nextElement();
            sb.append(h.getName()).append(": ").append(h.getValue()).append('\n');
        }
        return sb.toString().trim();
    }

    private void extractBodyParts(Part part, StringBuilder plainOut, StringBuilder htmlOut, int depth)
        throws MessagingException, IOException {
        if (depth > MAX_DEPTH || part == null) {
            return;
        }

        // Skip file attachments
        String disposition = part.getDisposition();
        if (disposition != null && Part.ATTACHMENT.equalsIgnoreCase(disposition)) {
            return;
        }

        if (part.isMimeType("text/plain")) {
            Object content = part.getContent();
            if (content != null) {
                if (!plainOut.isEmpty()) {
                    plainOut.append("\n\n");
                }
                plainOut.append(content.toString());
            }
        } else if (part.isMimeType("text/html")) {
            Object content = part.getContent();
            if (content != null) {
                if (!htmlOut.isEmpty()) {
                    htmlOut.append("\n");
                }
                htmlOut.append(content.toString());
            }
        } else if (part.isMimeType("multipart/*")) {
            Object content = part.getContent();
            if (content instanceof Multipart multipart) {
                for (int i = 0; i < multipart.getCount(); i++) {
                    BodyPart bodyPart = multipart.getBodyPart(i);
                    extractBodyParts(bodyPart, plainOut, htmlOut, depth + 1);
                }
            }
        } else if (part.isMimeType("message/rfc822")) {
            Object content = part.getContent();
            if (content instanceof Part nestedPart) {
                extractBodyParts(nestedPart, plainOut, htmlOut, depth + 1);
            }
        }
    }

    private String htmlToPlainText(String html) {
        String text = SCRIPT_STYLE_PATTERN.matcher(html).replaceAll(" ");
        text = BLOCK_BREAK_PATTERN.matcher(text).replaceAll("\n");
        text = HTML_TAG_PATTERN.matcher(text).replaceAll(" ");
        text = text.replace("&nbsp;", " ")
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'");
        return text.replaceAll("[ \\t]+", " ")
            .replaceAll("\\n{3,}", "\n\n")
            .trim();
    }

    private List<String> extractUrls(String plainText, String rawHtml, String subject) {
        Set<String> urls = new LinkedHashSet<>();
        collectUrls(subject, URL_PATTERN, urls);
        collectUrls(plainText, URL_PATTERN, urls);
        if (!rawHtml.isEmpty()) {
            collectUrls(rawHtml, HREF_PATTERN, urls);
            collectUrls(htmlToPlainText(rawHtml), URL_PATTERN, urls);
        }
        return new ArrayList<>(urls);
    }

    private void collectUrls(String text, Pattern pattern, Set<String> target) {
        if (text == null || text.isBlank()) {
            return;
        }
        Matcher matcher = pattern.matcher(text);
        while (matcher.find()) {
            String found = matcher.group(1);
            if (found != null) {
                // Trim common trailing sentence punctuation
                found = found.replaceAll("[.,;:!?\\])>\"']+$", "");
                if (!found.isBlank()) {
                    target.add(found);
                }
            }
        }
    }

    private String safeText(String value, String fallback) {
        return (value == null || value.isBlank()) ? fallback : value.trim();
    }
}
