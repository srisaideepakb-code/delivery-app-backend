package com.deliveryapp.dto;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class UserDto {
    private Long id;
    private String fullName;
    private String email;
    private String phoneNumber;
    private String role;
    private Boolean isEmailVerified;
    private Boolean isPhoneVerified;

    // SELLER-SPECIFIC FIELDS
    private String businessName;
    private String businessAddress;
}

