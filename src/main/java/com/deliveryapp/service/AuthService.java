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
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new RuntimeException("Email already registered");
        }

        if (request.getPhoneNumber() != null &&
                userRepository.existsByPhoneNumber(request.getPhoneNumber())) {
            throw new RuntimeException("Phone number already registered");
        }

        User user = new User();
        user.setFullName(request.getFullName());
        user.setEmail(request.getEmail());
        user.setPhoneNumber(request.getPhoneNumber());
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setRole(User.Role.USER);

        user = userRepository.save(user);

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
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getEmail(),
                        request.getPassword()
                )
        );

        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("User not found"));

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

        // TODO: Integrate SMS service here
        System.out.println("OTP for " + phoneNumber + ": " + otpCode);

        return new OtpResponse("OTP sent successfully", true);
    }

    @Transactional
    public AuthResponse verifyPhoneOtp(OtpVerifyRequest request) {
        Otp otp = otpRepository.findTopByIdentifierAndTypeAndIsUsedFalseAndExpiresAtAfterOrderByCreatedAtDesc(
                request.getIdentifier(),
                Otp.OtpType.PHONE_LOGIN,
                LocalDateTime.now()
        ).orElseThrow(() -> new RuntimeException("Invalid or expired OTP"));

        if (!otp.getOtpCode().equals(request.getOtpCode())) {
            throw new RuntimeException("Invalid OTP");
        }

        otp.setIsUsed(true);
        otpRepository.save(otp);

        User user = userRepository.findByPhoneNumber(request.getIdentifier())
                .orElseGet(() -> {
                    User newUser = new User();
                    newUser.setPhoneNumber(request.getIdentifier());
                    newUser.setEmail(request.getIdentifier() + "@phone.user");
                    newUser.setFullName("User " + request.getIdentifier());
                    newUser.setPassword(passwordEncoder.encode("PHONE_USER_" + System.currentTimeMillis()));
                    newUser.setIsPhoneVerified(true);
                    return userRepository.save(newUser);
                });

        user.setIsPhoneVerified(true);
        userRepository.save(user);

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

        // TODO: Integrate email service here
        System.out.println("Password reset OTP for " + email + ": " + otpCode);

        return new OtpResponse("OTP sent to your email", true);
    }

    @Transactional
    public MessageResponse resetPassword(PasswordResetRequest request) {
        Otp otp = otpRepository.findTopByIdentifierAndTypeAndIsUsedFalseAndExpiresAtAfterOrderByCreatedAtDesc(
                request.getEmail(),
                Otp.OtpType.PASSWORD_RESET,
                LocalDateTime.now()
        ).orElseThrow(() -> new RuntimeException("Invalid or expired OTP"));

        if (!otp.getOtpCode().equals(request.getOtpCode())) {
            throw new RuntimeException("Invalid OTP");
        }

        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("User not found"));

        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
        userRepository.save(user);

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
                .build();
    }
}