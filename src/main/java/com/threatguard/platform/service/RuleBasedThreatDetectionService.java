package com.threatguard.platform.service;

import com.threatguard.platform.dto.ParsedEmailData;
import com.threatguard.platform.dto.ThreatAssessment;
import com.threatguard.platform.entity.ThreatLevel;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Module 3 (Phase 1): Initial Rule-Based Threat Detection Service.
 * Evaluates extracted email subject, body, headers, and URLs to produce:
 * - SAFE       (score 0-24)
 * - SUSPICIOUS (score 25-54)
 * - MALICIOUS  (score 55-100)
 *
 * Kept decoupled via {@link ThreatDetectionEngine} so TF-IDF + Naive Bayes
 * can be integrated in the next project phase.
 */
@Service
public class RuleBasedThreatDetectionService implements ThreatDetectionEngine {

    public static final String DETECTOR_NAME = "Rule-Based Heuristic Engine v1 (Pre-ML Baseline)";

    private static final int SUSPICIOUS_THRESHOLD = 25;
    private static final int MALICIOUS_THRESHOLD = 55;

    private static final Map<String, Integer> URGENCY_PHRASES = new LinkedHashMap<>();
    private static final Map<String, Integer> CREDENTIAL_PHRASES = new LinkedHashMap<>();
    private static final Map<String, Integer> FINANCIAL_PHRASES = new LinkedHashMap<>();

    private static final List<String> SHORTENER_DOMAINS = List.of(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly"
    );

    private static final List<String> RISKY_TLDS = List.of(
        ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".click", ".zip", ".buzz", ".work", ".loan", ".rest"
    );

    private static final Pattern IPV4_URL_PATTERN = Pattern.compile(
        "(?i)^(?:https?|hxxps?)://(\\d{1,3}\\.){3}\\d{1,3}(?::\\d+)?(?:/.*)?$"
    );
    private static final Pattern EMAIL_EXTRACT_PATTERN = Pattern.compile(
        "([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,})"
    );
    private static final Pattern REPLY_TO_HEADER_PATTERN = Pattern.compile(
        "(?im)^Reply-To:\\s*(.+)$"
    );
    private static final Pattern RETURN_PATH_HEADER_PATTERN = Pattern.compile(
        "(?im)^Return-Path:\\s*(.+)$"
    );

    static {
        URGENCY_PHRASES.put("urgent action required", 18);
        URGENCY_PHRASES.put("account suspended", 20);
        URGENCY_PHRASES.put("account will be suspended", 20);
        URGENCY_PHRASES.put("temporarily suspended", 18);
        URGENCY_PHRASES.put("within 24 hours", 12);
        URGENCY_PHRASES.put("immediately", 8);
        URGENCY_PHRASES.put("act now", 12);
        URGENCY_PHRASES.put("final warning", 16);
        URGENCY_PHRASES.put("expire today", 15);
        URGENCY_PHRASES.put("unusual activity", 14);
        URGENCY_PHRASES.put("unauthorized login", 16);

        CREDENTIAL_PHRASES.put("verify your account", 20);
        CREDENTIAL_PHRASES.put("confirm your identity", 18);
        CREDENTIAL_PHRASES.put("reset your password", 14);
        CREDENTIAL_PHRASES.put("update your password", 16);
        CREDENTIAL_PHRASES.put("login credentials", 20);
        CREDENTIAL_PHRASES.put("enter your password", 24);
        CREDENTIAL_PHRASES.put("confirm your account", 16);
        CREDENTIAL_PHRASES.put("click here to verify", 20);
        CREDENTIAL_PHRASES.put("security verification", 12);

        FINANCIAL_PHRASES.put("wire transfer", 22);
        FINANCIAL_PHRASES.put("gift card", 20);
        FINANCIAL_PHRASES.put("bank account details", 24);
        FINANCIAL_PHRASES.put("credit card number", 24);
        FINANCIAL_PHRASES.put("cvv", 22);
        FINANCIAL_PHRASES.put("otp", 18);
        FINANCIAL_PHRASES.put("one-time password", 18);
        FINANCIAL_PHRASES.put("claim your prize", 20);
        FINANCIAL_PHRASES.put("lottery winner", 24);
        FINANCIAL_PHRASES.put("overdue invoice", 12);
        FINANCIAL_PHRASES.put("refund pending", 14);
    }

    @Override
    public ThreatAssessment analyze(ParsedEmailData emailData) {
        int score = 0;
        List<String> reasons = new ArrayList<>();
        Set<String> indicators = new LinkedHashSet<>();

        String combinedText = (
            nullSafe(emailData.subject()) + " " + nullSafe(emailData.body())
        ).toLowerCase(Locale.ROOT);

        // 1. Check urgency / social-engineering pressure phrases
        score += evaluatePhraseGroup(
            combinedText, URGENCY_PHRASES, "Urgency / threat language detected", reasons, indicators, 30
        );

        // 2. Check credential-harvesting phishing phrases
        score += evaluatePhraseGroup(
            combinedText, CREDENTIAL_PHRASES, "Credential-verification phishing cues detected", reasons, indicators, 35
        );

        // 3. Check financial / sensitive-data solicitation phrases
        score += evaluatePhraseGroup(
            combinedText, FINANCIAL_PHRASES, "Sensitive financial or OTP request detected", reasons, indicators, 35
        );

        // 4. Inspect extracted URLs
        score += evaluateUrls(emailData.extractedUrls(), reasons, indicators);

        // 5. Inspect sender header mismatches (From vs Reply-To / Return-Path)
        score += evaluateHeaderMismatches(emailData.sender(), emailData.rawHeaders(), reasons, indicators);

        // 6. Inspect formatting anomalies (excessive caps or exclamation marks in subject)
        score += evaluateSubjectFormatting(emailData.subject(), reasons, indicators);

        int cappedScore = Math.min(100, Math.max(0, score));
        ThreatLevel verdict;
        if (cappedScore >= MALICIOUS_THRESHOLD) {
            verdict = ThreatLevel.MALICIOUS;
        } else if (cappedScore >= SUSPICIOUS_THRESHOLD) {
            verdict = ThreatLevel.SUSPICIOUS;
        } else {
            verdict = ThreatLevel.SAFE;
        }

        if (reasons.isEmpty()) {
            reasons.add("No suspicious phishing phrases, risky URL patterns, or header mismatches were triggered.");
            reasons.add("This baseline check passed; always verify unexpected senders independently.");
        }

        return new ThreatAssessment(
            verdict,
            cappedScore,
            DETECTOR_NAME,
            reasons,
            new ArrayList<>(indicators)
        );
    }

    private int evaluatePhraseGroup(
        String text,
        Map<String, Integer> phraseWeights,
        String categoryLabel,
        List<String> reasons,
        Set<String> indicators,
        int maxGroupPoints
    ) {
        int groupPoints = 0;
        List<String> hits = new ArrayList<>();
        for (Map.Entry<String, Integer> entry : phraseWeights.entrySet()) {
            if (text.contains(entry.getKey())) {
                hits.add(entry.getKey());
                indicators.add(entry.getKey());
                groupPoints += entry.getValue();
            }
        }
        if (!hits.isEmpty()) {
            int applied = Math.min(maxGroupPoints, groupPoints);
            reasons.add(categoryLabel + ": " + String.join(", ", hits) + " (+" + applied + " pts).");
            return applied;
        }
        return 0;
    }

    private int evaluateUrls(List<String> urls, List<String> reasons, Set<String> indicators) {
        if (urls == null || urls.isEmpty()) {
            return 0;
        }
        int urlPoints = 0;
        int ipUrlCount = 0;
        int httpLoginCount = 0;
        int shortenerCount = 0;
        int riskyTldCount = 0;
        int atSymbolCount = 0;

        for (String rawUrl : urls) {
            String normalized = rawUrl.replaceFirst("(?i)^hxxps://", "https://")
                .replaceFirst("(?i)^hxxp://", "http://");
            if (normalized.toLowerCase(Locale.ROOT).startsWith("www.")) {
                normalized = "http://" + normalized;
            }

            if (IPV4_URL_PATTERN.matcher(rawUrl).matches()) {
                ipUrlCount++;
                indicators.add("ip-based-url");
                urlPoints += 25;
            }

            if (normalized.contains("@")) {
                atSymbolCount++;
                indicators.add("url-at-symbol-obfuscation");
                urlPoints += 22;
            }

            try {
                URI uri = URI.create(normalized);
                String scheme = nullSafe(uri.getScheme()).toLowerCase(Locale.ROOT);
                String host = nullSafe(uri.getHost()).toLowerCase(Locale.ROOT);
                String path = nullSafe(uri.getPath()).toLowerCase(Locale.ROOT);

                if ("http".equals(scheme) && (path.contains("login") || path.contains("verify")
                    || path.contains("account") || path.contains("password") || path.contains("signin"))) {
                    httpLoginCount++;
                    indicators.add("insecure-http-login-link");
                    urlPoints += 18;
                }

                if (SHORTENER_DOMAINS.contains(host)) {
                    shortenerCount++;
                    indicators.add("url-shortener:" + host);
                    urlPoints += 12;
                }

                for (String tld : RISKY_TLDS) {
                    if (host.endsWith(tld)) {
                        riskyTldCount++;
                        indicators.add("risky-tld:" + tld);
                        urlPoints += 16;
                        break;
                    }
                }
            } catch (IllegalArgumentException ignored) {
                // Malformed URL string inside email is mildly suspicious
                indicators.add("malformed-url");
                urlPoints += 8;
            }
        }

        if (ipUrlCount > 0) {
            reasons.add("Contains " + ipUrlCount + " link(s) pointing directly to a raw IP address instead of a domain.");
        }
        if (atSymbolCount > 0) {
            reasons.add("Contains " + atSymbolCount + " obfuscated URL(s) with an '@' symbol that can hide the true host.");
        }
        if (httpLoginCount > 0) {
            reasons.add("Contains " + httpLoginCount + " insecure HTTP link(s) targeting login, account, or verification pages.");
        }
        if (shortenerCount > 0) {
            reasons.add("Contains " + shortenerCount + " shortened URL(s) that conceal the final destination.");
        }
        if (riskyTldCount > 0) {
            reasons.add("Contains " + riskyTldCount + " link(s) using a high-risk top-level domain commonly abused in phishing.");
        }

        return Math.min(45, urlPoints);
    }

    private int evaluateHeaderMismatches(
        String sender,
        String rawHeaders,
        List<String> reasons,
        Set<String> indicators
    ) {
        int points = 0;
        String fromDomain = extractDomain(sender);

        String replyToValue = findHeaderValue(rawHeaders, REPLY_TO_HEADER_PATTERN);
        String replyToDomain = extractDomain(replyToValue);
        if (!fromDomain.isEmpty() && !replyToDomain.isEmpty() && !fromDomain.equalsIgnoreCase(replyToDomain)) {
            points += 18;
            indicators.add("reply-to-domain-mismatch");
            reasons.add(
                "Sender domain (" + fromDomain + ") does not match Reply-To domain (" + replyToDomain + ")."
            );
        }

        String returnPathValue = findHeaderValue(rawHeaders, RETURN_PATH_HEADER_PATTERN);
        String returnPathDomain = extractDomain(returnPathValue);
        if (!fromDomain.isEmpty() && !returnPathDomain.isEmpty() && !fromDomain.equalsIgnoreCase(returnPathDomain)) {
            points += 12;
            indicators.add("return-path-mismatch");
            reasons.add(
                "Sender domain (" + fromDomain + ") differs from Return-Path domain (" + returnPathDomain + ")."
            );
        }

        return Math.min(25, points);
    }

    private int evaluateSubjectFormatting(String subject, List<String> reasons, Set<String> indicators) {
        if (subject == null || subject.isBlank()) {
            return 0;
        }
        int points = 0;
        long exclamationCount = subject.chars().filter(c -> c == '!').count();
        if (exclamationCount >= 2) {
            points += 6;
            indicators.add("excessive-punctuation");
            reasons.add("Subject uses repeated exclamation marks to create urgency.");
        }

        String lettersOnly = subject.replaceAll("[^A-Za-z]", "");
        if (lettersOnly.length() >= 10) {
            long upperCount = lettersOnly.chars().filter(Character::isUpperCase).count();
            double ratio = (double) upperCount / lettersOnly.length();
            if (ratio >= 0.70) {
                points += 8;
                indicators.add("all-caps-subject");
                reasons.add("Subject is predominantly written in uppercase letters.");
            }
        }
        return points;
    }

    private String findHeaderValue(String rawHeaders, Pattern pattern) {
        if (rawHeaders == null || rawHeaders.isBlank()) {
            return "";
        }
        Matcher matcher = pattern.matcher(rawHeaders);
        return matcher.find() ? matcher.group(1).trim() : "";
    }

    private String extractDomain(String headerValue) {
        if (headerValue == null || headerValue.isBlank()) {
            return "";
        }
        Matcher matcher = EMAIL_EXTRACT_PATTERN.matcher(headerValue);
        if (matcher.find()) {
            String email = matcher.group(1);
            int at = email.indexOf('@');
            return at >= 0 ? email.substring(at + 1).toLowerCase(Locale.ROOT) : "";
        }
        return "";
    }

    private String nullSafe(String value) {
        return value == null ? "" : value;
    }
}
