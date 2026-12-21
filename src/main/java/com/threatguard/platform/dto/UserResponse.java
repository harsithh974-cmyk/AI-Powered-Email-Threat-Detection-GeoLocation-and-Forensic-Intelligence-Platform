package com.threatguard.platform.dto;

import com.threatguard.platform.entity.User;

import java.time.LocalDateTime;

/**
 * Safe user representation returned to the frontend (excludes password hash).
 */
public record UserResponse(
    Long id,
    String fullName,
    String email,
    String role,
    LocalDateTime createdAt
) {
    public static UserResponse fromEntity(User user) {
        return new UserResponse(
            user.getId(),
            user.getFullName(),
            user.getEmail(),
            user.getRole(),
            user.getCreatedAt()
        );
    }
}
