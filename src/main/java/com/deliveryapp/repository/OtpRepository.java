package com.deliveryapp.repository;

import com.deliveryapp.entity.Otp;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.Optional;

@Repository
public interface OtpRepository extends JpaRepository<Otp, Long> {
    Optional<Otp> findTopByIdentifierAndTypeAndIsUsedFalseAndExpiresAtAfterOrderByCreatedAtDesc(
            String identifier,
            Otp.OtpType type,
            LocalDateTime currentTime
    );

    void deleteByExpiresAtBefore(LocalDateTime dateTime);
}