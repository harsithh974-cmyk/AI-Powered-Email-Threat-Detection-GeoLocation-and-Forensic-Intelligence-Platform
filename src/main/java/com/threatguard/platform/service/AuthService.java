package com.threatguard.platform.service;

import com.threatguard.platform.dto.RegisterRequest;
import com.threatguard.platform.dto.UserResponse;
import com.threatguard.platform.entity.User;
import com.threatguard.platform.repository.UserRepository;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * Module 1: User Authentication Service.
 * Handles registration with BCrypt hashing, duplicate email prevention,
 * and Spring Security UserDetails lookup backed by MySQL.
 */
@Service
public class AuthService implements UserDetailsService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public AuthService(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Transactional
    public UserResponse register(RegisterRequest request) {
        String normalizedEmail = request.getEmail().trim().toLowerCase();
        String trimmedName = request.getFullName().trim();

        if (!request.getPassword().equals(request.getConfirmPassword())) {
            throw new IllegalArgumentException("Password and confirm password do not match.");
        }

        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            throw new IllegalArgumentException("An account with this email address already exists.");
        }

        String passwordHash = passwordEncoder.encode(request.getPassword());
        User user = new User(trimmedName, normalizedEmail, passwordHash);
        User saved = userRepository.save(user);
        return UserResponse.fromEntity(saved);
    }

    @Transactional(readOnly = true)
    public User findByEmail(String email) {
        return userRepository.findByEmailIgnoreCase(email.trim().toLowerCase())
            .orElseThrow(() -> new UsernameNotFoundException("User account not found."));
    }

    @Transactional(readOnly = true)
    public UserResponse getUserProfile(String email) {
        return UserResponse.fromEntity(findByEmail(email));
    }

    @Override
    @Transactional(readOnly = true)
    public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
        User user = userRepository.findByEmailIgnoreCase(email.trim().toLowerCase())
            .orElseThrow(() -> new UsernameNotFoundException("Invalid email or password."));

        return new org.springframework.security.core.userdetails.User(
            user.getEmail(),
            user.getPasswordHash(),
            List.of(new SimpleGrantedAuthority("ROLE_" + user.getRole()))
        );
    }
}
