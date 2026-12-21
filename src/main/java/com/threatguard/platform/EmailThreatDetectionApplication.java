package com.threatguard.platform;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

/**
 * Entry point for the AI-Powered Email Threat Detection, GeoLocation
 * and Forensic Intelligence Platform (Phase 1: Modules 1-3).
 */
@SpringBootApplication
@EntityScan(basePackages = "com.threatguard.platform.entity")
@EnableJpaRepositories(basePackages = "com.threatguard.platform.repository")
public class EmailThreatDetectionApplication {

    public static void main(String[] args) {
        SpringApplication.run(EmailThreatDetectionApplication.class, args);
    }
}
