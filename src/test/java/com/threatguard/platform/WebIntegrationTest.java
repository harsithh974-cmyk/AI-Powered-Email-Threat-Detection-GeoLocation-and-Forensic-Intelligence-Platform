package com.threatguard.platform;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.threatguard.platform.entity.User;
import com.threatguard.platform.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
class WebIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Test
    void fullWorkflowModulesOneTwoAndThree() throws Exception {
        // 1. Unauthenticated request to protected API returns 401
        mockMvc.perform(get("/api/emails"))
            .andExpect(status().isUnauthorized());

        // 2. Module 1: Weak/mismatched registration fails validation
        String badRegisterJson = objectMapper.writeValueAsString(Map.of(
            "fullName", "Arjun Kumar",
            "email", "arjun@college.edu",
            "password", "Password@123",
            "confirmPassword", "Different@123"
        ));
        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(badRegisterJson))
            .andExpect(status().isBadRequest());

        // 3. Module 1: Valid registration saves BCrypt hash in database
        String registerJson = objectMapper.writeValueAsString(Map.of(
            "fullName", "Arjun Kumar",
            "email", "arjun@college.edu",
            "password", "Password@123",
            "confirmPassword", "Password@123"
        ));
        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(registerJson))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.user.email").value("arjun@college.edu"))
            .andExpect(jsonPath("$.user.passwordHash").doesNotExist());

        User savedUser = userRepository.findByEmailIgnoreCase("arjun@college.edu").orElseThrow();
        assertNotEquals("Password@123", savedUser.getPasswordHash());
        assertTrue(savedUser.getPasswordHash().startsWith("$2"));

        // 4. Duplicate registration rejected
        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(registerJson))
            .andExpect(status().isBadRequest());

        // 5. Wrong password rejected with 401
        mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                    "email", "arjun@college.edu",
                    "password", "Wrong@999"
                ))))
            .andExpect(status().isUnauthorized());

        // 6. Valid login creates authenticated session
        MvcResult loginResult = mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of(
                    "email", "arjun@college.edu",
                    "password", "Password@123"
                ))))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.user.fullName").value("Arjun Kumar"))
            .andReturn();

        MockHttpSession session = (MockHttpSession) loginResult.getRequest().getSession(false);

        // 7. Module 2 + 3: Upload and analyze malicious sample .eml
        byte[] emlBytes = Files.readAllBytes(Path.of("sample-emails/malicious_phishing_bank.eml"));
        MockMultipartFile emlFile = new MockMultipartFile(
            "file", "malicious_phishing_bank.eml", "message/rfc822", emlBytes
        );

        MvcResult uploadResult = mockMvc.perform(multipart("/api/emails/analyze")
                .file(emlFile)
                .session(session))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.threatLevel").value("MALICIOUS"))
            .andExpect(jsonPath("$.extractedUrls[0]").value("http://secure-login-check.xyz/verify/account"))
            .andReturn();

        JsonNode body = objectMapper.readTree(uploadResult.getResponse().getContentAsString());
        long createdId = body.get("id").asLong();
        assertTrue(body.get("reasons").size() > 0);
        assertEquals("malicious_phishing_bank.eml", body.get("fileName").asText());

        // 8. History listing & detail lookup
        mockMvc.perform(get("/api/emails").session(session))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$[0].id").value(createdId))
            .andExpect(jsonPath("$[0].threatLevel").value("MALICIOUS"));

        mockMvc.perform(get("/api/emails/" + createdId).session(session))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.id").value(createdId));

        // 9. Delete record
        mockMvc.perform(delete("/api/emails/" + createdId).session(session))
            .andExpect(status().isOk());

        mockMvc.perform(get("/api/emails").session(session))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.length()").value(0));

        // 10. Logout invalidates session
        mockMvc.perform(post("/api/auth/logout").session(session))
            .andExpect(status().isOk());

        mockMvc.perform(get("/api/auth/me").session(session))
            .andExpect(status().isUnauthorized());
    }
}
