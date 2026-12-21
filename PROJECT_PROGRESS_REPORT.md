# PROJECT PROGRESS REPORT

## AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform

> **Review Scope Notice:** This progress report covers **only the first 3 core modules** of the proposed 8-module platform for the current project review meeting. The remaining **5 modules** (GeoLocation, Header Forensics, URL Reputation, Threat Intelligence Dashboard, and Forensic Reporting/Alerting) are **planned for subsequent development phases** and are not implemented yet.

---

### Document Control & Review Information

| Field | Details |
| :--- | :--- |
| **Project Title** | AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform |
| **Report Type** | Interim Project Progress Report (Phase 1 Review) |
| **Review Date** | December 21, 2026 |
| **Current Scope** | Modules 1 to 3 (out of 8 planned modules) |
| **Technology Stack** | HTML, CSS, JavaScript · Java, Spring Boot · MySQL · TF-IDF & Naive Bayes |
| **Submitted By** | `[Team Name / Student Names & Roll Numbers]` |
| **Department / Semester** | `[Department Name / Semester]` |
| **Project Guide / Reviewer** | `[Guide Name, Designation]` |

> **Documentation Note:** Because the project source-code workspace provided during report preparation is empty, this report reflects the current scope submitted for review (**Modules 1–3**). All sample email values, UI layouts, and probability bars in Section 9 are **conceptual mockups with illustrative placeholder data**—not live application screenshots or measured model benchmark results.

---

## Table of Contents

1. [Project Introduction](#1-project-introduction)
2. [Problem Statement](#2-problem-statement)
3. [Project Objectives](#3-project-objectives)
4. [Proposed System](#4-proposed-system)
5. [Architecture Diagram](#5-architecture-diagram)
6. [Explanation of the 3 Current Modules](#6-explanation-of-the-3-current-modules)
7. [Technologies Used](#7-technologies-used)
8. [Current Development Progress](#8-current-development-progress)
9. [Expected Output and Conceptual UI Mockups](#9-expected-output-and-conceptual-ui-mockups)
10. [Challenges and Solutions](#10-challenges-and-solutions)
11. [Future Development Plan for the Remaining 5 Modules](#11-future-development-plan-for-the-remaining-5-modules)
12. [Conclusion](#12-conclusion)

---

## 1. Project Introduction

Email remains one of the most widely used communication channels in academic institutions, businesses, and personal life. At the same time, it is the primary delivery mechanism for phishing attacks, credential theft, malware links, and social-engineering scams. Attackers routinely disguise fraudulent messages as urgent bank alerts, academic notices, invoice reminders, or password-reset requests.

The **AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform** is an engineering-college web application designed to help users inspect suspicious `.eml` email files safely before clicking any links or trusting the sender. The full system is envisioned as an **8-module platform** combining user access control, email parsing, machine learning-based classification, sender IP geolocation, header forensics, URL reputation checks, analytics, and automated reporting.

To follow a disciplined, phased software development lifecycle, the project is being developed incrementally:

- **Current Review Phase (Modules 1–3):** Establishes the foundation—user authentication, `.eml` file upload and parsing, and core AI-based text classification (**Safe**, **Suspicious**, or **Malicious**).
- **Future Phases (Modules 4–8):** Will add IP geolocation, deep header/authentication forensics, URL reputation lookup, an analytics dashboard, and downloadable forensic reports.

---

## 2. Problem Statement

Conventional spam filters operate silently behind email servers and provide limited transparency when a student, analyst, or administrator wants to inspect a specific suspicious message manually. Existing challenges include:

1. **Difficulty inspecting raw `.eml` files:** Standard users cannot easily read raw email headers, MIME-encoded bodies, or embedded links inside a suspicious email file.
2. **Rising sophistication of phishing content:** Simple keyword blocklists fail when attackers vary wording, formatting, or urgency cues.
3. **Lack of clear, categorized verdicts:** Many basic tools provide binary *spam / not-spam* output without distinguishing borderline **Suspicious** emails from high-risk **Malicious** messages.
4. **Absence of a unified educational/forensic workflow:** Students and security beginners often need multiple separate tools to parse an email, check its text risk, trace sender origins, and document findings.

Therefore, there is a need for a lightweight, web-based platform that starts with secure access, reliable `.eml` parsing, and interpretable machine learning classification—and is architected cleanly to expand into geolocation and forensic intelligence in later phases.

---

## 3. Project Objectives

### 3.1 Objectives for the Current Phase (Modules 1–3)

- To build a **User Authentication module** supporting registration, login, logout, and basic input/session validation using Spring Boot and MySQL.
- To implement an **Email Upload and Parsing module** that accepts `.eml` files and extracts structured fields: sender, receiver, subject, email body, headers, and embedded URLs.
- To develop an **AI-Based Email Threat Detection module** using text preprocessing, **TF-IDF** feature extraction, and **Naive Bayes** classification to categorize emails as **Safe**, **Suspicious**, or **Malicious**.
- To design a modular backend and database structure capable of integrating the remaining 5 forensic and intelligence modules without major rework.

### 3.2 Long-Term Objectives (Planned Modules 4–8 — Not Yet Implemented)

- To extract sender IP addresses and map approximate geographic origins.
- To analyze email header integrity and authentication records (such as SPF, DKIM, and DMARC checks).
- To evaluate extracted URLs and sender domains against reputation indicators.
- To provide a threat intelligence dashboard and automated forensic report export.

---

## 4. Proposed System

The proposed platform follows a classic **three-tier web application architecture** paired with a **machine learning classification pipeline**.

### 4.1 Current Phase Scope (Modules 1–3)

1. A user accesses the web portal via a browser (HTML, CSS, JavaScript) and registers or logs in through **Module 1 (User Authentication)**.
2. After authentication, the user uploads a suspicious `.eml` file through **Module 2 (Email Upload and Parsing)**, which validates the file format and extracts metadata, body text, headers, and URLs.
3. The extracted text is forwarded to **Module 3 (AI-Based Email Threat Detection)**, where it is preprocessed, converted into TF-IDF numerical features, and classified by a Naive Bayes model into one of three categories: **Safe**, **Suspicious**, or **Malicious**.
4. The parsed fields and predicted threat category are returned to the frontend for clear display to the user.

### 4.2 Planned Full-Platform Scope (Modules 4–8 — Future Phases)

Once the current 3 modules are finalized and tested, the parsed headers, IPs, URLs, and classification results produced by Modules 2 and 3 will serve directly as inputs to Modules 4 through 8 (IP GeoLocation, Header Forensics, URL Reputation, Dashboard Analytics, and Forensic Reporting). **None of Modules 4–8 are claimed as complete at this stage.**

---

## 5. Architecture Diagram

### 5.1 System Architecture (Current Scope vs. Planned Extensions)

Solid borders represent the **current review scope (Modules 1–3)**. Dashed borders represent **planned future modules (Modules 4–8)** scheduled for later phases.

```mermaid
flowchart TD
    User["User / Analyst (Web Browser)"]

    subgraph Frontend["Presentation Layer (HTML, CSS, JavaScript)"]
        UI_Auth["Login & Register Pages"]
        UI_Upload[".eml Upload & Parsed View"]
        UI_Result["Threat Classification View"]
    end

    subgraph Backend["Application Layer (Java, Spring Boot)"]
        M1["Module 1: User Authentication\n(Register, Login, Logout, Validation)"]
        M2["Module 2: Email Upload & Parsing\n(Sender, Receiver, Subject, Body, Headers, URLs)"]
        M3["Module 3: AI Threat Detection\n(Preprocessing -> TF-IDF -> Naive Bayes)"]
    end

    subgraph Data["Data Layer (MySQL)"]
        DB[("MySQL Database\n(Users, Uploaded Emails,\nDetection Results)")]
    end

    subgraph Planned["Planned Future Modules (Not Yet Implemented)"]
        M4["Module 4: IP GeoLocation"]
        M5["Module 5: Header Forensics"]
        M6["Module 6: URL Reputation"]
        M7["Module 7: Threat Dashboard"]
        M8["Module 8: Forensic Reports"]
    end

    User --> UI_Auth
    User --> UI_Upload
    UI_Auth --> M1
    UI_Upload --> M2
    M1 --> DB
    M2 --> DB
    M2 --> M3
    M3 --> DB
    M3 --> UI_Result

    M2 -. "Planned Input" .-> M4
    M2 -. "Planned Input" .-> M5
    M2 -. "Planned Input" .-> M6
    M3 -. "Planned Input" .-> M7
    M4 -.-> M7
    M5 -.-> M7
    M6 -.-> M7
    M7 -.-> M8

    classDef planned fill:#f8fafc,stroke:#94a3b8,stroke-dasharray: 5 5,color:#475569;
    class M4,M5,M6,M7,M8 planned;
```

### 5.2 Module 3 Machine Learning Pipeline Flowchart

```mermaid
flowchart LR
    A["Raw Email Subject\n& Body Text"] --> B["Text Preprocessing\n(Lowercase, Clean Symbols,\nStopword Removal, Tokenize)"]
    B --> C["TF-IDF Feature\nExtraction\n(Numerical Weight Vector)"]
    C --> D["Naive Bayes\nClassifier\n(Probability Scoring)"]
    D --> E{"3-Class Verdict"}
    E --> F["Safe"]
    E --> G["Suspicious"]
    E --> H["Malicious"]
```

### 5.3 Architectural Layer Summary

| Layer | Role in Current Scope (Modules 1–3) |
| :--- | :--- |
| **Presentation Layer** | Responsive HTML, CSS, and JavaScript pages for login/registration, `.eml` file upload, extracted metadata preview, and threat classification display. |
| **Application Layer** | Java & Spring Boot REST/web controllers and service classes handling user authentication, file validation, `.eml` parsing, and threat-detection orchestration. |
| **ML Classification Layer** | Text preprocessing pipeline, TF-IDF vectorizer, and Naive Bayes classifier assigning emails to **Safe**, **Suspicious**, or **Malicious**. |
| **Data Layer** | MySQL relational database persisting user accounts and designed to store parsed email metadata and classification results. |

---

## 6. Explanation of the 3 Current Modules

### 6.1 Module 1: User Authentication

**Purpose:** Restrict platform access to registered users and establish a foundation for associating uploaded emails and future forensic reports with individual accounts.

**Core Sub-Features:**
- **User Registration:** Accepts basic user details (e.g., name, email address, password), validates required fields and email format, checks for duplicate email records, and stores user credentials in MySQL.
- **User Login and Logout:** Verifies entered credentials against stored user records, initializes an authenticated session on successful login, and invalidates the session on logout.
- **Basic Authentication and Validation:** Performs both client-side (JavaScript/HTML) and server-side (Spring Boot) validation for empty fields, invalid email patterns, minimum password rules, and unauthorized access redirection to the login page.

**Conceptual Database Table (`users`):**

| Column | Purpose |
| :--- | :--- |
| `id` | Primary key (auto-increment) |
| `full_name` | Registered user's display name |
| `email` | Unique login identifier |
| `password_hash` | Stored hashed password (never plain text in target design) |
| `created_at` | Account registration timestamp |

**Module Inputs & Outputs:**
- *Input:* Registration details or login credentials.
- *Output:* Account creation confirmation, active authenticated session (redirect to Upload page), validation error messages, or logout confirmation.

---

### 6.2 Module 2: Email Upload and Parsing

**Purpose:** Accept raw suspicious email files safely in standard `.eml` format and extract human-readable and machine-usable fields without forcing the user to open the email in a mail client or click unsafe links.

**Core Sub-Features:**
- **`.eml` File Upload:** Allows authenticated users to select and upload `.eml` files with basic validation on file extension and upload size.
- **Core Metadata Extraction:** Parses standard RFC 5322 email header fields to extract:
  - **Sender** (`From`)
  - **Receiver** (`To`)
  - **Subject** (`Subject`)
- **Body, Headers, and URL Extraction:**
  - Extracts plain-text content (and strips HTML markup where HTML bodies are encountered) for readability and ML preprocessing.
  - Captures raw email headers (e.g., `Received`, `Return-Path`, `MIME-Version`, `Content-Type`) for inspection now and forensic analysis in Module 5 later.
  - Extracts embedded URLs using regular-expression / link-pattern matching and displays them safely as non-clickable text.

**Conceptual Database Table (`parsed_emails`):**

| Column | Purpose |
| :--- | :--- |
| `id` | Primary key |
| `user_id` | Foreign key referencing `users(id)` |
| `file_name` | Original uploaded `.eml` filename |
| `sender` / `receiver` / `subject` | Extracted core header metadata |
| `email_body` | Extracted readable body text |
| `raw_headers` | Captured raw email headers (foundation for Modules 4 & 5) |
| `extracted_urls` | Extracted URLs stored as structured text / child records |
| `uploaded_at` | Upload timestamp |

**Module Inputs & Outputs:**
- *Input:* Raw `.eml` email file uploaded by an authenticated user.
- *Output:* Structured view of Sender, Receiver, Subject, Body text, Raw Headers, and Extracted URLs.

---

### 6.3 Module 3: AI-Based Email Threat Detection

**Purpose:** Automatically analyze the textual content of parsed emails and classify them into three actionable risk levels using classical, interpretable Natural Language Processing (NLP) and machine learning.

**Core Sub-Features:**
- **Email Text Preprocessing:**
  - Combines relevant text (typically subject + extracted body).
  - Converts text to lowercase for uniformity.
  - Removes punctuation, extra whitespace, HTML remnants, and non-informative noise.
  - Removes common stopwords (e.g., *the*, *is*, *and*) and tokenizes remaining words.
- **TF-IDF Feature Extraction:**
  - Converts cleaned email text into numerical vectors using **Term Frequency–Inverse Document Frequency (TF-IDF)**.
  - Gives higher weight to distinctive words that appear frequently in suspicious emails (e.g., *urgent*, *verify*, *suspended*) and lower weight to generic words appearing across most emails.
- **Naive Bayes Classification:**
  - Applies **Naive Bayes**, a fast, lightweight probabilistic classifier well-suited for text classification tasks with TF-IDF features.
  - Computes relative class likelihoods using Bayes' theorem assuming conditional feature independence.
- **Three-Class Threat Output:**
  - **Safe:** Normal legitimate-style message with low risk indicators.
  - **Suspicious:** Message containing unusual wording, urgency, or borderline risk cues requiring user caution.
  - **Malicious:** Message strongly matching known phishing/scam textual patterns.

**Conceptual Database Table (`threat_results`):**

| Column | Purpose |
| :--- | :--- |
| `id` | Primary key |
| `email_id` | Foreign key referencing `parsed_emails(id)` |
| `predicted_label` | Output category: `Safe`, `Suspicious`, or `Malicious` |
| `confidence_notes` | Model probability/score snapshot (where surfaced) |
| `model_used` | Classifier reference (`TF-IDF + Naive Bayes`) |
| `analyzed_at` | Classification timestamp |

**Why TF-IDF + Naive Bayes for Phase 1?**
- Easy to explain mathematically and demonstrate during college reviews.
- Low computational overhead (runs smoothly on standard student laptops without GPUs).
- Provides a strong, interpretable baseline model before considering heavier deep-learning or hybrid models in future work.

---

## 7. Technologies Used

| Category | Technology | Role in the Project | Why Chosen |
| :--- | :--- | :--- | :--- |
| **Frontend** | HTML5 | Page structure (forms, upload interface, tables) | Lightweight, standard, no heavy build setup |
| **Frontend** | CSS3 | Layout, visual hierarchy, status badges (`Safe`, `Suspicious`, `Malicious`) | Clean, readable UI suitable for review demos |
| **Frontend** | JavaScript | Client-side validation, dynamic DOM updates, API communication | Native browser scripting for responsive feedback |
| **Backend** | Java | Core application and parsing logic | Strongly typed, reliable, widely taught in engineering curricula |
| **Backend** | Spring Boot | Web/REST framework, request routing, session/auth handling, DB integration | Rapid backend development with clean MVC/service layering |
| **Database** | MySQL | Persistent storage for users, parsed emails, and threat results | Mature relational database ideal for structured forensic records |
| **Machine Learning** | TF-IDF | Converts preprocessed email text into weighted numerical feature vectors | Effective, interpretable text representation for spam/phishing detection |
| **Machine Learning** | Naive Bayes | Probabilistic 3-class email classifier (`Safe`, `Suspicious`, `Malicious`) | Fast training/inference and strong baseline for text classification |

> **Integration Note:** TF-IDF and Naive Bayes can be integrated directly within the Java stack or invoked as a companion classification module/service behind Spring Boot, keeping the frontend workflow seamless for the user. Specific third-party library versions should be recorded in the final implementation report once finalized in the build configuration.

---

## 8. Current Development Progress

To keep the progress review transparent and accurate, the table below clearly separates **Completed** (within the current 3-module review scope), **Ongoing** (refinement, validation, and testing), and **Planned** (remaining 5 modules not yet started).

### 8.1 Module-Wise Progress Matrix

| Module # | Module Name | Sub-Features / Tasks | Status | Remarks |
| :---: | :--- | :--- | :---: | :--- |
| **1** | **User Authentication** | User Registration | **Completed** *(Phase 1 Scope)* | Core registration workflow defined in current review scope |
| **1** | **User Authentication** | User Login & Logout | **Completed** *(Phase 1 Scope)* | Login and logout session flow covered in current scope |
| **1** | **User Authentication** | Basic Authentication & Validation | **Ongoing** *(Refinement)* | Ongoing hardening of edge-case inputs, duplicate checks, and password hashing verification |
| **2** | **Email Upload and Parsing** | Upload `.eml` email files | **Completed** *(Phase 1 Scope)* | Standard `.eml` file upload flow |
| **2** | **Email Upload and Parsing** | Extract sender, receiver, subject | **Completed** *(Phase 1 Scope)* | Core RFC header metadata extraction |
| **2** | **Email Upload and Parsing** | Extract body, headers, and URLs | **Ongoing** *(Refinement)* | Ongoing testing across multipart HTML/plain-text `.eml` samples and obfuscated URL edge cases |
| **3** | **AI-Based Email Threat Detection** | Email text preprocessing | **Completed** *(Phase 1 Scope)* | Cleaning, lowercasing, stopword removal, tokenization |
| **3** | **AI-Based Email Threat Detection** | TF-IDF feature extraction | **Completed** *(Phase 1 Scope)* | Vectorization of cleaned email text |
| **3** | **AI-Based Email Threat Detection** | Naive Bayes classification | **Completed** *(Phase 1 Scope)* | Model integration for 3-class prediction |
| **3** | **AI-Based Email Threat Detection** | Classify Safe / Suspicious / Malicious | **Ongoing** *(Evaluation)* | Ongoing threshold tuning and formal accuracy/precision/recall evaluation on labeled test datasets |
| **4** | IP Extraction & GeoLocation Mapping | Extract sender IPs & map origin | **Planned** | Scheduled for Phase 2 — *Not Started* |
| **5** | Deep Email Header & Forensic Analysis | SPF/DKIM/DMARC & mail hop tracing | **Planned** | Scheduled for Phase 2 — *Not Started* |
| **6** | URL & Domain Reputation Analysis | Risk scoring & blacklist checks | **Planned** | Scheduled for Phase 3 — *Not Started* |
| **7** | Threat Intelligence Dashboard & Analytics | History charts, trends, KPIs | **Planned** | Scheduled for Phase 3 — *Not Started* |
| **8** | Automated Forensic Report & Alerting | Exportable PDF/HTML forensic report | **Planned** | Scheduled for Phase 4 — *Not Started* |

### 8.2 Overall Progress Summary

| Category | Module Count | Share of Full 8-Module Vision |
| :--- | :---: | :---: |
| **Active / Current Review Scope (Modules 1–3)** | 3 Modules | 3 / 8 modules in Phase 1 (core flows & ongoing testing) |
| **Planned Future Work (Modules 4–8)** | 5 Modules | 5 / 8 modules not yet started |

> **Important Honesty Statement:** Formal classification metrics (such as accuracy, precision, recall, F1-score, and confusion matrix) are **not reported as achieved results yet** because systematic benchmark testing across a documented dataset is part of the ongoing evaluation activity prior to the final submission.

---

## 9. Expected Output and Conceptual UI Mockups

> **Label Notice:** All figures below are **CONCEPTUAL UI MOCKUPS** created to illustrate the expected interface and sample output of Modules 1–3 for the review meeting. They are **not live screenshots** from a deployed build, and all email addresses, URLs, keywords, and percentage bars are **illustrative placeholder examples**.

### 9.1 Module 1 — Expected Output: User Authentication Screen

Expected behavior:
- Clean split login/registration screen with tab switching.
- Inline validation messages for invalid email formats or missing required fields.
- Authenticated users proceed to the Upload page; unauthenticated requests redirect to Login.
- Clicking **Logout** clears the session and returns the user to the Login screen.

![Conceptual UI Mockup - Module 1 User Authentication](./mockups/mockup_module1_auth.svg)

```text
+-----------------------------------------------------------------------+
|  [CONCEPTUAL UI MOCKUP - MODULE 1: USER AUTHENTICATION]               |
+---------------------------+-------------------------------------------+
|  Email Threat Detection   |   [ Login ]      Register                 |
|  GeoLocation & Forensics  |                                           |
|                           |   Email Address:                          |
|  * User Auth              |   [ student@college.edu               ]   |
|  * .eml Upload & Parsing  |                                           |
|  * TF-IDF + Naive Bayes   |   Password:                               |
|                           |   [ **********                        ]   |
|  Review Scope:            |   [v] Valid format checked                |
|  Modules 1-3 of 8         |   [         Sign In (Button)          ]   |
+---------------------------+-------------------------------------------+
```

---

### 9.2 Module 2 — Expected Output: `.eml` Upload and Parsed Output Screen

Expected behavior:
- User selects a `.eml` file and clicks **Parse & Analyze Email**.
- System extracts and displays **From**, **To**, **Subject**, **Plain-Text Body**, **Raw Headers**, and **Extracted URLs** as non-clickable text (to prevent accidental clicks on malicious links).

![Conceptual UI Mockup - Module 2 Email Upload and Parsing](./mockups/mockup_module2_upload.svg)

```text
+-----------------------------------------------------------------------+
|  [CONCEPTUAL UI MOCKUP - MODULE 2: SAMPLE PARSED .EML OUTPUT]         |
+-----------------------------------------------------------------------+
|  Upload .eml: [ suspicious_invoice_sample.eml (14.2 KB) ] [ Parse ]   |
+-----------------------------------+-----------------------------------+
|  EXTRACTED METADATA               |  EXTRACTED URLs (2 Sample Links)  |
|  From: billing@example-login.test |  1. http://example-verify.test/.. |
|  To:   recipient@college.edu      |  2. http://example-reset.test/..  |
|  Subj: Urgent: Verify Account     |  (Displayed as non-clickable txt) |
+-----------------------------------+-----------------------------------+
|  EXTRACTED BODY (Plain Text)      |  EXTRACTED RAW HEADERS            |
|  Dear User, verify your account   |  Received: from mail.example...   |
|  within 24 hours to avoid         |  Return-Path: <bounce@example...> |
|  temporary suspension...          |  MIME-Version: 1.0                |
+-----------------------------------+-----------------------------------+
```

---

### 9.3 Module 3 — Expected Output: AI-Based Threat Detection Result Screen

Expected behavior:
- Prominent color-coded classification badge: **Safe** (green), **Suspicious** (amber), or **Malicious** (red).
- Optional illustrative display of class probability breakdown and high-weight TF-IDF tokens contributing to the decision.
- Clear visual flow showing Preprocessing → TF-IDF → Naive Bayes → Result.

![Conceptual UI Mockup - Module 3 AI Threat Detection Result](./mockups/mockup_module3_detection.svg)

```text
+-----------------------------------------------------------------------+
|  [CONCEPTUAL UI MOCKUP - MODULE 3: ILLUSTRATIVE ML OUTPUT]            |
+-----------------------------------------------------------------------+
|  VERDICT: [ MALICIOUS ]   File: suspicious_invoice_sample.eml         |
|  Classes: ( Safe )  ( Suspicious )  [ MALICIOUS ]                     |
+-----------------------------------+-----------------------------------+
|  SAMPLE PROBABILITIES             |  SAMPLE TF-IDF KEYWORDS           |
|  Malicious  [############## ] 78% |  [urgent] [verify] [account]      |
|  Suspicious [###            ] 16% |  [login]  [suspension] [confirm]  |
|  Safe       [#              ]  6% |  (Illustrative placeholder data)  |
+-----------------------------------+-----------------------------------+
|  Pipeline: Preprocess -> TF-IDF -> Naive Bayes -> Threat Label Output |
+-----------------------------------------------------------------------+
```

---

## 10. Challenges and Solutions

| # | Challenge Encountered / Anticipated | Impact | Solution / Mitigation Approach |
| :---: | :--- | :--- | :--- |
| **1** | **Inconsistent `.eml` structure (plain text vs. HTML vs. multipart)** | Some emails nest body content inside multipart MIME blocks, causing garbled or empty body extraction. | Parse email streams using MIME-aware logic, fall back cleanly between `text/plain` and stripped `text/html` parts, and validate malformed files gracefully. |
| **2** | **Safe handling and extraction of embedded URLs** | Rendering extracted URLs as live hyperlinks risks accidental clicks; noisy text can break URL regex patterns. | Extract URLs with structured regex patterns, deduplicate results, and render them strictly as escaped, non-clickable plain text in the UI. |
| **3** | **3-class classification (`Safe` / `Suspicious` / `Malicious`) with Naive Bayes** | Public datasets are often binary (*ham vs. spam/phishing*), making the middle **Suspicious** category harder to define consistently. | Use probability thresholds or tri-class labeling criteria (e.g., high-confidence benign → Safe, borderline/moderate probability → Suspicious, high-confidence threat → Malicious) and refine thresholds during ongoing evaluation. |
| **4** | **Text noise and TF-IDF vocabulary mismatch** | HTML tags, punctuation, signatures, and random strings inflate vocabulary size and dilute classification quality. | Apply a consistent preprocessing pipeline (lowercasing, HTML stripping, symbol cleanup, stopword removal) identically during both training and prediction. |
| **5** | **Authentication security & validation edge cases** | Weak validation or plain-text password storage creates basic security risks even in a student prototype. | Enforce both frontend and backend validation, reject duplicate email registrations, protect upload/result routes with active session checks, and store hashed passwords in MySQL. |
| **6** | **Designing for future Modules 4–8 without refactoring** | Tightly coupling Modules 2 and 3 could make adding GeoLocation, header forensics, and reports difficult later. | Store extracted raw headers, body text, and URLs cleanly as structured fields in MySQL so upcoming modules can consume them directly. |

---

## 11. Future Development Plan for the Remaining 5 Modules

The remaining **5 modules** are **planned (not yet implemented)** and will be executed in structured phases after receiving faculty feedback on Modules 1–3.

### 11.1 Planned Development Roadmap

```mermaid
flowchart LR
    P1["Phase 1 (Current Review)\nModules 1-3:\nAuth, .eml Parser,\nTF-IDF + Naive Bayes"]
    P2["Phase 2 (Next)\nModule 4: IP GeoLocation\nModule 5: Header Forensics"]
    P3["Phase 3\nModule 6: URL Reputation\nModule 7: Threat Dashboard"]
    P4["Phase 4 (Final)\nModule 8: Forensic Reports\n& System Evaluation"]

    P1 --> P2 --> P3 --> P4
```

### 11.2 Breakdown of the Remaining 5 Planned Modules

| Module # | Planned Module Name | Key Proposed Features | Target Phase | Dependency on Modules 1–3 |
| :---: | :--- | :--- | :---: | :--- |
| **4** | **Sender IP Extraction & GeoLocation Mapping** | Extract originating public IP addresses from `Received` headers; look up approximate country, region, city, and ISP; plot sender location on a map view. | **Phase 2** | Uses raw headers saved by **Module 2** |
| **5** | **Deep Email Header & Forensic Analysis** | Trace multi-hop mail routing path; inspect authentication indicators (`SPF`, `DKIM`, `DMARC` results from headers); detect spoofed `From` vs. `Return-Path` mismatches. | **Phase 2** | Uses raw headers saved by **Module 2** |
| **6** | **URL & Domain Reputation Analysis** | Inspect extracted URLs for suspicious traits (IP-based links, URL shorteners, excessive subdomains, punycode); integrate optional reputation API/blacklist checks. | **Phase 3** | Uses extracted URLs saved by **Module 2** |
| **7** | **Threat Intelligence Dashboard & Analytics** | Aggregate historical scan results per user/admin; show counts of Safe, Suspicious, and Malicious emails; charts of threat trends and top flagged indicators. | **Phase 3** | Uses records from **Modules 2–6** in MySQL |
| **8** | **Automated Forensic Report Generation & Alerting** | Generate downloadable, structured forensic reports (PDF/HTML) combining verdict, headers, IPs, URLs, and recommendations; optionally trigger high-risk alerts. | **Phase 4** | Consolidates outputs from **Modules 2–7** |

### 11.3 Planned Quality & Testing Milestones (Final Phases)

- Assemble and document a balanced, labeled email dataset (benign, suspicious, and phishing samples).
- Measure and report genuine evaluation metrics: **Accuracy, Precision, Recall, F1-Score**, and **Confusion Matrix**.
- Perform end-to-end integration testing across authentication, upload, parsing, ML prediction, geolocation, forensics, and report generation.
- Validate security hygiene (password hashing verification, upload size limits, XSS-safe rendering of untrusted email content).

---

## 12. Conclusion

The first phase of the **AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform** establishes the essential core workflow through **3 focused modules**:

1. **User Authentication** provides controlled access, basic validation, and session lifecycle management.
2. **Email Upload and Parsing** transforms raw `.eml` files into structured metadata, readable body text, raw headers, and non-clickable URLs.
3. **AI-Based Email Threat Detection** applies text preprocessing, **TF-IDF** feature extraction, and **Naive Bayes** classification to assign emails to **Safe**, **Suspicious**, or **Malicious** categories.

Rather than attempting to build all 8 modules at once, this phased approach ensures that the foundational data pipeline—authenticating users, parsing `.eml` evidence safely, and performing interpretable ML classification—is sound before expanding into geolocation, deep header forensics, URL reputation, analytics, and report generation. Feedback gathered from project guides and faculty members during this review meeting will guide final refinement of Modules 1–3 and prioritize the transition into **Phase 2 (Modules 4 and 5)**.

---

### Quick Faculty Review Checklist *(Optional Reference)*

- [ ] Confirm approval of the 3-class labeling strategy (**Safe**, **Suspicious**, **Malicious**) for Module 3.
- [ ] Confirm preferred dataset source and evaluation metrics for final benchmarking of the Naive Bayes model.
- [ ] Approve the planned scope and order of **Phase 2 (Modules 4 & 5: IP GeoLocation and Header Forensics)**.
- [ ] Replace placeholder header fields (`[Team Name]`, `[Guide Name]`, `[Department]`) and attach live screenshots once final testing is complete.

