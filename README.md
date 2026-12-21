# AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform

**Third-Year B.Tech Information Technology Project — Phase 1 Build (Modules 1–3 Only)**

A functional Java Spring Boot full-stack web application featuring a dark navy cybersecurity investigation dashboard for safely inspecting suspicious `.eml` email files.

> **Scope Notice:** This build intentionally implements **only the first 3 modules** for the current progress review. The remaining 5 modules (IP GeoLocation, deep header forensics, URL reputation lookup, analytics dashboard, and automated PDF reporting) are **not implemented yet** and are reserved for future phases.

---

## Implemented Modules (Phase 1)

| Module | Name | Implemented Capabilities |
| :---: | :--- | :--- |
| **1** | **User Authentication** | Registration, login, logout, client & server password policy validation, duplicate email check, **BCrypt** password hashing, **MySQL** user persistence, and `HttpSession` route protection. |
| **2** | **Email Upload & Parsing** | Drag-and-drop or browse `.eml` upload, extension/content/size validation (5 MB max), **Jakarta Mail** (`MimeMessage`) parsing of `From`, `To`/`CC`, `Subject`, `Date`, plain-text body (with HTML-to-text fallback for multipart emails), raw RFC 5322 headers, and deduplicated URL extraction rendered safely as **non-clickable text**. |
| **3** | **Threat Detection (Baseline)** | Rule-based heuristic engine evaluating urgency phrasing, credential-harvesting phrases, financial/OTP requests, suspicious URL patterns (raw IP links, HTTP login links, URL shorteners, risky TLDs, `@` obfuscation), `From` vs `Reply-To`/`Return-Path` domain mismatches, and subject formatting. Returns **SAFE**, **SUSPICIOUS**, or **MALICIOUS** with a `0–100` score and clear human-readable reasons. |

### Future ML Integration Point (TF-IDF + Naive Bayes)

Module 3 is decoupled behind the Java interface:

```text
src/main/java/com/threatguard/platform/service/ThreatDetectionEngine.java
```

Currently, `RuleBasedThreatDetectionService` implements this interface. In the next phase, a **TF-IDF + Naive Bayes** classifier service can implement `ThreatDetectionEngine` and be plugged in via Spring dependency injection without changing controllers, entities, or frontend code.

---

## Technology Stack

- **Frontend:** HTML5, CSS3, Vanilla JavaScript (served from `src/main/resources/static/`)
- **Backend:** Java 17, Spring Boot 3.3.5, Spring MVC, Spring Security, Spring Data JPA
- **Database:** MySQL 8.0+ (`H2` in-memory is used strictly in `src/test/` for automated tests)
- **Email Parsing:** Jakarta Mail API + Eclipse Angus Mail 2.0.3
- **Password Hashing:** BCrypt (`BCryptPasswordEncoder`)
- **Build Tool:** Apache Maven 3.9+

---

## Project Structure

```text
├── pom.xml
├── run.bat                                    # Windows helper launcher (auto-selects JDK 17)
├── database/
│   └── schema.sql                             # MySQL 8 schema (users, analyzed_emails)
├── sample-emails/                             # Safe test .eml files (.example/.test domains)
│   ├── safe_college_notice.eml
│   ├── suspicious_delivery_alert.eml
│   ├── malicious_phishing_bank.eml
│   └── malicious_credential_harvest.eml
├── src/main/java/com/threatguard/platform/
│   ├── EmailThreatDetectionApplication.java
│   ├── config/
│   │   ├── SecurityConfig.java
│   │   └── GlobalExceptionHandler.java
│   ├── controller/
│   │   ├── AuthController.java                # /api/auth/*
│   │   ├── EmailController.java               # /api/emails/*
│   │   └── PageController.java                # /, /login, /register, /dashboard
│   ├── dto/
│   │   ├── ApiErrorResponse.java
│   │   ├── EmailAnalysisResponse.java
│   │   ├── EmailSummaryResponse.java
│   │   ├── LoginRequest.java
│   │   ├── ParsedEmailData.java
│   │   ├── RegisterRequest.java
│   │   ├── ThreatAssessment.java
│   │   └── UserResponse.java
│   ├── entity/
│   │   ├── AnalyzedEmail.java
│   │   ├── ThreatLevel.java
│   │   └── User.java
│   ├── repository/
│   │   ├── AnalyzedEmailRepository.java
│   │   └── UserRepository.java
│   └── service/
│       ├── AuthService.java                   # Module 1
│       ├── EmailAnalysisService.java          # Module 2 -> 3 orchestration & persistence
│       ├── EmailParsingService.java           # Module 2 (Jakarta Mail)
│       ├── RuleBasedThreatDetectionService.java # Module 3 (Baseline)
│       └── ThreatDetectionEngine.java         # Module 3 pluggable interface
├── src/main/resources/
│   ├── application.properties
│   └── static/
│       ├── login.html
│       ├── register.html
│       ├── dashboard.html
│       ├── css/styles.css
│       └── js/
│           ├── api.js
│           ├── auth.js
│           └── dashboard.js
└── src/test/                                  # JUnit 5 + MockMvc tests
```

---

## Windows Installation & Execution Guide (VS Code / Antigravity IDE)

### Step 1: Verify Prerequisites

1. **JDK 17** installed (this project targets Java 17; if JDK 11 is first on your `PATH`, set `JAVA_HOME` to JDK 17 before running Maven).
   ```powershell
   $env:JAVA_HOME = "C:\Program Files\Java\jdk-17.0.12"
   $env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
   java -version
   ```
2. **MySQL Server 8.0** running locally on port `3306`.
3. **Apache Maven 3.9+** (or use the included `run.bat`, which automatically locates Maven on `PATH` or inside `%USERPROFILE%\.m2\wrapper\dists`).

### Step 2: Set Up the MySQL Database

Open **MySQL Workbench** or the MySQL CLI and run `database/schema.sql`:

```powershell
& "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe" -u root -p < database/schema.sql
```

This creates the database `email_threat_db` with two tables:
- `users`
- `analyzed_emails`

*(Spring Boot also sets `spring.jpa.hibernate.ddl-auto=update` and `createDatabaseIfNotExist=true` as a convenience.)*

### Step 3: Configure Database Credentials

In `src/main/resources/application.properties`, the defaults are:
```properties
spring.datasource.username=${DB_USERNAME:root}
spring.datasource.password=${DB_PASSWORD:root}
```

Set your actual MySQL password using environment variables (recommended, avoids committing secrets):

```powershell
$env:DB_USERNAME = "root"
$env:DB_PASSWORD = "YOUR_MYSQL_PASSWORD"
```

### Step 4: Run the Application

**Option A — Double-click or run `run.bat`:**
```powershell
.\run.bat
```

**Option B — Run directly with Maven (PowerShell):**
```powershell
$env:JAVA_HOME = "C:\Program Files\Java\jdk-17.0.12"
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
mvn spring-boot:run
```

Then open your browser at:
- **Login:** `http://localhost:8080/login`
- **Register:** `http://localhost:8080/register`
- **Dashboard:** `http://localhost:8080/dashboard` (redirects to `/login` if not signed in)

---

## Testing Instructions for All 3 Modules

### Automated Test Suite (JUnit 5 + Spring MockMvc)

Run all unit and end-to-end integration tests (uses in-memory H2 in MySQL mode, so no live MySQL password is required for tests):

```powershell
$env:JAVA_HOME = "C:\Program Files\Java\jdk-17.0.12"
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
mvn test
```

### Manual UI Testing Checklist

#### Module 1 — User Authentication
1. Open `http://localhost:8080/register`.
2. Try submitting a weak password (e.g., `abc123`) → verify both inline rules and error alert block submission.
3. Register a valid user (e.g., Name: `Test Analyst`, Email: `analyst@college.edu`, Password: `Password@123`).
4. Try registering the same email again → confirm the backend rejects duplicates (`400`).
5. Inspect `SELECT id, full_name, email, password_hash FROM email_threat_db.users;` in MySQL Workbench → verify `password_hash` starts with `$2a$` (BCrypt, never plain text).
6. Log in at `/login` → confirm redirect to `/dashboard` and analyst name shown in the top bar.
7. Click **Logout** → confirm session clears and navigating back to `/dashboard` redirects to `/login`.

#### Module 2 — Email Upload & Parsing
1. Try uploading a `.txt` or `.pdf` file → confirm rejection (`Invalid file type`).
2. Upload `sample-emails/safe_college_notice.eml` → verify **From**, **To/CC**, **Subject**, **Date**, **Body**, **Extracted URLs (1)**, and **Raw Headers** tabs populate accurately.
3. Upload `sample-emails/malicious_phishing_bank.eml` → verify multipart email body and HTML `href` URL extraction works cleanly and URLs render as **non-clickable text** with a working **Copy** button.
4. Refresh the page → confirm previously scanned emails load from MySQL in **Recent Scan History**.
5. Click **View** on a history row → confirm details reload. Click **Delete** → confirm removal from MySQL and updated KPI counts.

#### Module 3 — Threat Detection (Rule-Based Baseline)
Upload all 4 test files in `sample-emails/` and confirm expected classification verdicts:

| Sample `.eml` File | Expected Verdict | Why It Triggers |
| :--- | :---: | :--- |
| `safe_college_notice.eml` | **SAFE** | Clean academic notice, no phishing cues or suspicious URLs |
| `suspicious_delivery_alert.eml` | **SUSPICIOUS** | Overdue invoice, 24-hour urgency, Return-Path domain mismatch, URL shortener (`bit.ly`) |
| `malicious_phishing_bank.eml` | **MALICIOUS** | Urgent ALL-CAPS subject with `!!`, account suspension + password/OTP cues, HTTP login link on `.xyz`, `Reply-To` & `Return-Path` mismatches |
| `malicious_credential_harvest.eml` | **MALICIOUS** | Final warning, password reset/credential solicitation, raw IP URL (`203.0.113.45`), `@` URL obfuscation, `.top` TLD, `Reply-To` mismatch |

---

## Security Notes

- **Password Storage:** BCrypt via `BCryptPasswordEncoder` (never logged or returned in API JSON).
- **XSS Protection:** All untrusted `.eml` content (sender, subject, body, headers, URLs) is rendered strictly via DOM `textContent`—never `innerHTML`.
- **Safe Link Handling:** Extracted URLs are shown as plain non-clickable text with a Copy button so analysts do not accidentally open phishing links.
- **Session Isolation:** Users can only view or delete their own scan records (`findByIdAndUserId`). Session ID is rotated on login to prevent session fixation.
- **CSRF Note:** CSRF protection is relaxed on `/api/**` with `SameSite=Lax` cookies to keep local REST testing simple. For a public production deployment, enable `CookieCsrfTokenRepository.withHttpOnlyFalse()` and send the `X-XSRF-TOKEN` header from `api.js`.
