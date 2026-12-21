package com.threatguard.platform.repository;

import com.threatguard.platform.entity.AnalyzedEmail;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface AnalyzedEmailRepository extends JpaRepository<AnalyzedEmail, Long> {

    List<AnalyzedEmail> findByUserIdOrderByAnalyzedAtDesc(Long userId);

    Optional<AnalyzedEmail> findByIdAndUserId(Long id, Long userId);
}
