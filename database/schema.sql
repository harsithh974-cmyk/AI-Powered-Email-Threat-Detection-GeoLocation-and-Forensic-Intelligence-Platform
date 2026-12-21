-- =====================================================================
-- AI-Powered Email Threat Detection, GeoLocation & Forensic Platform
-- Phase 1 Database Schema (Modules 1-3 Only)
-- Database: MySQL 8.0+
-- =====================================================================

CREATE DATABASE IF NOT EXISTS email_threat_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE email_threat_db;

-- Module 1: User Authentication
CREATE TABLE IF NOT EXISTS users (
    id BIGINT NOT NULL AUTO_INCREMENT,
    full_name VARCHAR(100) NOT NULL,
    email VARCHAR(150) NOT NULL,
    password_hash VARCHAR(100) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'USER',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    CONSTRAINT uk_users_email UNIQUE (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Module 2 & Module 3: Parsed .eml Emails & Threat Detection Results
CREATE TABLE IF NOT EXISTS analyzed_emails (
    id BIGINT NOT NULL AUTO_INCREMENT,
    user_id BIGINT NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    file_size_bytes BIGINT NOT NULL,
    sender VARCHAR(500),
    receiver TEXT,
    subject VARCHAR(1000),
    email_date VARCHAR(120),
    email_body LONGTEXT,
    raw_headers LONGTEXT,
    extracted_urls_json LONGTEXT,
    threat_level VARCHAR(20) NOT NULL,
    threat_score INT NOT NULL,
    detector_name VARCHAR(100) NOT NULL,
    detection_reasons_json LONGTEXT,
    matched_indicators_json LONGTEXT,
    analyzed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    INDEX idx_analyzed_emails_user_time (user_id, analyzed_at DESC),
    CONSTRAINT fk_analyzed_emails_user
        FOREIGN KEY (user_id) REFERENCES users (id)
        ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
