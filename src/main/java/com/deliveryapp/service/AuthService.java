package com.deliveryapp.service;

import com.deliveryapp.dto.*;
import com.deliveryapp.entity.Otp;
import com.deliveryapp.entity.User;
import com.deliveryapp.repository.OtpRepository;
import com.deliveryapp.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Random;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final OtpRepository otpRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;
    private final UserDetailsService userDetailsService;

    @Transactional
    public AuthResponse register(RegisterRequest request) {
        // Validate email
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new RuntimeException("Email already registered");
        }

        // Validate phone number
        if (request.getPhoneNumber() != null &&
                userRepository.existsByPhoneNumber(request.getPhoneNumber())) {
            throw new RuntimeException("Phone number already registered");
        }

        // Determine role (default to USER if not specified)
        User.Role userRole = User.Role.USER;
        if (request.getRole() != null) {
            try {
                userRole = User.Role.valueOf(request.getRole().toUpperCase());
            } catch (IllegalArgumentException e) {
                throw new RuntimeException("Invalid role. Must be USER or SELLER");
            }
        }

        // Validate seller-specific fields
        if (userRole == User.Role.SELLER) {
            if (request.getBusinessName() == null || request.getBusinessName().trim().isEmpty()) {
                throw new RuntimeException("Business name is required for sellers");
            }
            if (request.getBusinessAddress() == null || request.getBusinessAddress().trim().isEmpty()) {
                throw new RuntimeException("Business address is required for sellers");
            }
        }

        // Create user
        User user = new User();
        user.setFullName(request.getFullName());
        user.setEmail(request.getEmail());
        user.setPhoneNumber(request.getPhoneNumber());
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setRole(userRole);

        // Set seller-specific fields
        if (userRole == User.Role.SELLER) {
            user.setBusinessName(request.getBusinessName());
            user.setBusinessAddress(request.getBusinessAddress());
        }

        user = userRepository.save(user);

        // Generate tokens
        UserDetails userDetails = userDetailsService.loadUserByUsername(user.getEmail());
        String accessToken = jwtService.generateToken(userDetails);
        String refreshToken = jwtService.generateRefreshToken(userDetails);

        user.setRefreshToken(refreshToken);
        userRepository.save(user);

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .user(mapToUserDto(user))
                .build();
    }

    public AuthResponse login(LoginRequest request) {
        // Authenticate user
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getEmail(),
                        request.getPassword()
                )
        );

        // Get user
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("User not found"));

        // Generate tokens
        UserDetails userDetails = userDetailsService.loadUserByUsername(user.getEmail());
        String accessToken = jwtService.generateToken(userDetails);
        String refreshToken = jwtService.generateRefreshToken(userDetails);

        user.setRefreshToken(refreshToken);
        userRepository.save(user);

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .user(mapToUserDto(user))
                .build();
    }

    @Transactional
    public OtpResponse sendPhoneOtp(String phoneNumber) {
        String otpCode = generateOtp();

        Otp otp = new Otp();
        otp.setIdentifier(phoneNumber);
        otp.setOtpCode(otpCode);
        otp.setType(Otp.OtpType.PHONE_LOGIN);
        otp.setExpiresAt(LocalDateTime.now().plusMinutes(10));
        otp.setIsUsed(false);

        otpRepository.save(otp);

        // TODO: Integrate SMS service here (Twilio, AWS SNS, etc.)
        System.out.println("📱 OTP for " + phoneNumber + ": " + otpCode);

        return new OtpResponse("OTP sent successfully", true);
    }

    @Transactional
    public AuthResponse verifyPhoneOtp(OtpVerifyRequest request) {
        // Find valid OTP
        Otp otp = otpRepository.findTopByIdentifierAndTypeAndIsUsedFalseAndExpiresAtAfterOrderByCreatedAtDesc(
                request.getIdentifier(),
                Otp.OtpType.PHONE_LOGIN,
                LocalDateTime.now()
        ).orElseThrow(() -> new RuntimeException("Invalid or expired OTP"));

        // Verify OTP code
        if (!otp.getOtpCode().equals(request.getOtpCode())) {
            throw new RuntimeException("Invalid OTP");
        }

        // Mark OTP as used
        otp.setIsUsed(true);
        otpRepository.save(otp);

        // Find or create user
        User user = userRepository.findByPhoneNumber(request.getIdentifier())
                .orElseGet(() -> {
                    User newUser = new User();
                    newUser.setPhoneNumber(request.getIdentifier());
                    newUser.setEmail(request.getIdentifier() + "@phone.user");
                    newUser.setFullName("User " + request.getIdentifier());
                    newUser.setPassword(passwordEncoder.encode("PHONE_USER_" + System.currentTimeMillis()));
                    newUser.setIsPhoneVerified(true);
                    newUser.setRole(User.Role.USER); // Phone login creates USER accounts only
                    return userRepository.save(newUser);
                });

        user.setIsPhoneVerified(true);
        userRepository.save(user);

        // Generate tokens
        UserDetails userDetails = userDetailsService.loadUserByUsername(user.getEmail());
        String accessToken = jwtService.generateToken(userDetails);
        String refreshToken = jwtService.generateRefreshToken(userDetails);

        user.setRefreshToken(refreshToken);
        userRepository.save(user);

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .user(mapToUserDto(user))
                .build();
    }

    @Transactional
    public OtpResponse sendPasswordResetOtp(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("User not found with this email"));

        String otpCode = generateOtp();

        Otp otp = new Otp();
        otp.setIdentifier(email);
        otp.setOtpCode(otpCode);
        otp.setType(Otp.OtpType.PASSWORD_RESET);
        otp.setExpiresAt(LocalDateTime.now().plusMinutes(10));
        otp.setIsUsed(false);

        otpRepository.save(otp);

        // TODO: Integrate email service here (SendGrid, AWS SES, etc.)
        System.out.println("📧 Password reset OTP for " + email + ": " + otpCode);

        return new OtpResponse("OTP sent to your email", true);
    }

    @Transactional
    public MessageResponse resetPassword(PasswordResetRequest request) {
        // Find valid OTP
        Otp otp = otpRepository.findTopByIdentifierAndTypeAndIsUsedFalseAndExpiresAtAfterOrderByCreatedAtDesc(
                request.getEmail(),
                Otp.OtpType.PASSWORD_RESET,
                LocalDateTime.now()
        ).orElseThrow(() -> new RuntimeException("Invalid or expired OTP"));

        // Verify OTP
        if (!otp.getOtpCode().equals(request.getOtpCode())) {
            throw new RuntimeException("Invalid OTP");
        }

        // Update password
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("User not found"));

        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
        userRepository.save(user);

        // Mark OTP as used
        otp.setIsUsed(true);
        otpRepository.save(otp);

        return new MessageResponse("Password reset successfully");
    }

    public AuthResponse refreshToken(String refreshToken) {
        User user = userRepository.findByRefreshToken(refreshToken)
                .orElseThrow(() -> new RuntimeException("Invalid refresh token"));

        UserDetails userDetails = userDetailsService.loadUserByUsername(user.getEmail());

        if (!jwtService.isTokenValid(refreshToken, userDetails)) {
            throw new RuntimeException("Refresh token expired");
        }

        String newAccessToken = jwtService.generateToken(userDetails);
        String newRefreshToken = jwtService.generateRefreshToken(userDetails);

        user.setRefreshToken(newRefreshToken);
        userRepository.save(user);

        return AuthResponse.builder()
                .accessToken(newAccessToken)
                .refreshToken(newRefreshToken)
                .user(mapToUserDto(user))
                .build();
    }

    private String generateOtp() {
        Random random = new Random();
        return String.format("%06d", random.nextInt(999999));
    }

    private UserDto mapToUserDto(User user) {
        return UserDto.builder()
                .id(user.getId())
                .fullName(user.getFullName())
                .email(user.getEmail())
                .phoneNumber(user.getPhoneNumber())
                .role(user.getRole().name())
                .isEmailVerified(user.getIsEmailVerified())
                .isPhoneVerified(user.getIsPhoneVerified())
                .businessName(user.getBusinessName())
                .businessAddress(user.getBusinessAddress())
                .build();
    }
}

