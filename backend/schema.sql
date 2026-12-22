-- =============================================================================
-- Policy-Driven Zero Trust Network Access (ZTNA) Framework
-- MySQL 8.0+ Database Schema (Core Tables)
-- =============================================================================

CREATE DATABASE IF NOT EXISTS ztna_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE ztna_db;

-- 1. roles
CREATE TABLE IF NOT EXISTS roles (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(50) NOT NULL UNIQUE,
    description VARCHAR(255) NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 2. permissions
CREATE TABLE IF NOT EXISTS permissions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    code VARCHAR(100) NOT NULL UNIQUE,
    description VARCHAR(255) NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 3. role_permissions
CREATE TABLE IF NOT EXISTS role_permissions (
    role_id INT NOT NULL,
    permission_id INT NOT NULL,
    PRIMARY KEY (role_id, permission_id),
    CONSTRAINT fk_rp_role FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE,
    CONSTRAINT fk_rp_perm FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 4. users
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(80) NOT NULL UNIQUE,
    email VARCHAR(160) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role_id INT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    is_locked BOOLEAN NOT NULL DEFAULT FALSE,
    failed_attempts INT NOT NULL DEFAULT 0,
    locked_until DATETIME NULL,
    normal_hours_start TINYINT NOT NULL DEFAULT 8,
    normal_hours_end TINYINT NOT NULL DEFAULT 19,
    baseline_ip VARCHAR(64) NOT NULL DEFAULT '127.0.0.1',
    baseline_country VARCHAR(64) NOT NULL DEFAULT 'IN',
    baseline_lat DOUBLE NOT NULL DEFAULT 12.9716,
    baseline_lon DOUBLE NOT NULL DEFAULT 77.5946,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_user_role FOREIGN KEY (role_id) REFERENCES roles(id),
    full_name VARCHAR(160) NOT NULL DEFAULT '',
    status VARCHAR(16) NOT NULL DEFAULT 'APPROVED',
    requested_role_id INT NULL,
    registered_ip VARCHAR(64) NOT NULL DEFAULT '127.0.0.1',
    last_seen_ip VARCHAR(64) NULL,
    reviewed_by VARCHAR(80) NULL,
    reviewed_at DATETIME NULL,
    rejection_reason VARCHAR(255) NULL,
    trust_score INT NOT NULL DEFAULT 100,
    CONSTRAINT fk_user_requested_role FOREIGN KEY (requested_role_id) REFERENCES roles(id),
    INDEX idx_users_username (username)
) ENGINE=InnoDB;

-- 5. mfa_secrets (TOTP secret encrypted at rest using Fernet)
CREATE TABLE IF NOT EXISTS mfa_secrets (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL UNIQUE,
    encrypted_secret TEXT NOT NULL,
    is_enrolled BOOLEAN NOT NULL DEFAULT FALSE,
    last_used_step BIGINT NOT NULL DEFAULT 0,
    enrolled_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_mfa_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 6. devices
CREATE TABLE IF NOT EXISTS devices (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    fingerprint_hash VARCHAR(128) NOT NULL,
    device_name VARCHAR(120) NOT NULL,
    os_info VARCHAR(120) NOT NULL DEFAULT 'Unknown OS',
    is_trusted BOOLEAN NOT NULL DEFAULT TRUE,
    is_revoked BOOLEAN NOT NULL DEFAULT FALSE,
    last_seen_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_device_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY uq_user_fingerprint (user_id, fingerprint_hash),
    INDEX idx_device_fp (fingerprint_hash)
) ENGINE=InnoDB;

-- 7. policies (JSON policy rules + OPA-compatible schema + threshold config)
CREATE TABLE IF NOT EXISTS policies (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(120) NOT NULL UNIQUE,
    description VARCHAR(255) NOT NULL DEFAULT '',
    effect VARCHAR(16) NOT NULL DEFAULT 'ALLOW',
    priority INT NOT NULL DEFAULT 100,
    rules_json JSON NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 8. resources
CREATE TABLE IF NOT EXISTS resources (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(140) NOT NULL,
    slug VARCHAR(100) NOT NULL UNIQUE,
    category VARCHAR(60) NOT NULL,
    required_permission VARCHAR(100) NOT NULL,
    sensitivity_level VARCHAR(20) NOT NULL DEFAULT 'LOW',
    min_trust_offset INT NOT NULL DEFAULT 0,
    description VARCHAR(255) NOT NULL DEFAULT '',
    department VARCHAR(50) NOT NULL DEFAULT '',
    required_trust_score INT NOT NULL DEFAULT 70,
    content_preview TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_resource_slug (slug)
) ENGINE=InnoDB;

-- 9. sessions (Server-side session state for instant revocation & continuous monitoring)
CREATE TABLE IF NOT EXISTS sessions (
    id VARCHAR(64) PRIMARY KEY,
    user_id INT NOT NULL,
    jti VARCHAR(64) NOT NULL UNIQUE,
    device_id INT NULL,
    device_fingerprint VARCHAR(128) NOT NULL,
    ip_address VARCHAR(64) NOT NULL,
    geo_country VARCHAR(64) NOT NULL DEFAULT 'IN',
    geo_lat DOUBLE NOT NULL DEFAULT 12.9716,
    geo_lon DOUBLE NOT NULL DEFAULT 77.5946,
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    current_trust_score INT NOT NULL DEFAULT 100,
    step_up_verified_at DATETIME NULL,
    last_totp_verified_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_activity_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME NOT NULL,
    termination_reason VARCHAR(255) NULL,
    CONSTRAINT fk_session_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_session_device FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE SET NULL,
    INDEX idx_sessions_user_status (user_id, status),
    INDEX idx_sessions_jti (jti)
) ENGINE=InnoDB;

-- 10. context_events
CREATE TABLE IF NOT EXISTS context_events (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    session_id VARCHAR(64) NULL,
    user_id INT NOT NULL,
    event_type VARCHAR(40) NOT NULL,
    ip_address VARCHAR(64) NOT NULL,
    geo_country VARCHAR(64) NOT NULL DEFAULT 'IN',
    geo_lat DOUBLE NOT NULL DEFAULT 12.9716,
    geo_lon DOUBLE NOT NULL DEFAULT 77.5946,
    device_fingerprint VARCHAR(128) NOT NULL,
    request_path VARCHAR(255) NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_ce_session FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE SET NULL,
    CONSTRAINT fk_ce_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_ce_user_time (user_id, created_at),
    INDEX idx_ce_session_time (session_id, created_at)
) ENGINE=InnoDB;

-- 11. trust_history
CREATE TABLE IF NOT EXISTS trust_history (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    session_id VARCHAR(64) NOT NULL,
    user_id INT NOT NULL,
    previous_score INT NOT NULL,
    new_score INT NOT NULL,
    decision VARCHAR(24) NOT NULL,
    factors_json JSON NOT NULL,
    trigger_source VARCHAR(40) NOT NULL DEFAULT 'REQUEST',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_th_session FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
    CONSTRAINT fk_th_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_th_session_time (session_id, created_at)
) ENGINE=InnoDB;

-- 12. audit_logs (Sanitized — never stores passwords, TOTP secrets, or JWTs)
CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    user_id INT NULL,
    username VARCHAR(80) NOT NULL DEFAULT 'anonymous',
    session_id VARCHAR(64) NULL,
    event_type VARCHAR(64) NOT NULL,
    resource_slug VARCHAR(100) NULL,
    decision VARCHAR(24) NOT NULL,
    trust_score_before INT NULL,
    trust_score_after INT NULL,
    trust_delta INT NULL,
    ip_address VARCHAR(64) NOT NULL DEFAULT '',
    reason VARCHAR(500) NOT NULL DEFAULT '',
    metadata_json JSON NULL,
    CONSTRAINT fk_audit_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_audit_time (timestamp),
    INDEX idx_audit_user (username),
    INDEX idx_audit_decision (decision)
) ENGINE=InnoDB;

-- 13. security_events
CREATE TABLE IF NOT EXISTS security_events (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    severity VARCHAR(20) NOT NULL DEFAULT 'MEDIUM',
    event_type VARCHAR(64) NOT NULL,
    user_id INT NULL,
    session_id VARCHAR(64) NULL,
    ip_address VARCHAR(64) NOT NULL DEFAULT '',
    description VARCHAR(500) NOT NULL,
    resolved BOOLEAN NOT NULL DEFAULT FALSE,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_se_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_se_time (created_at),
    INDEX idx_se_severity (severity)
) ENGINE=InnoDB;

-- 14. trust_score_events (every change to a user's lasting trust score)
CREATE TABLE IF NOT EXISTS trust_score_events (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    resource_slug VARCHAR(100) NULL,
    event_type VARCHAR(40) NOT NULL,
    delta INT NOT NULL,
    previous_score INT NOT NULL,
    new_score INT NOT NULL,
    reason VARCHAR(500) NOT NULL DEFAULT '',
    original_ip VARCHAR(64) NOT NULL DEFAULT '',
    attempted_ip VARCHAR(64) NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_tse_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_tse_user_time (user_id, created_at)
) ENGINE=InnoDB;
