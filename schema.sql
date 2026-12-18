-- ============================================================================
-- Data Security Approach on Cyber Crime with Web Vulnerability
-- Standalone MySQL Schema
-- Run: mysql -u root -p < schema.sql
-- ============================================================================

CREATE DATABASE IF NOT EXISTS cybersecurity_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE cybersecurity_db;

-- 1. Registered Users Table
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(150) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 2. Admin Accounts Table
-- Note: Default admin (username: admin, password: admin123) is auto-seeded
-- by app.py on first request/startup if this table is empty.
CREATE TABLE IF NOT EXISTS admin (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 3. Classified Messages Table
CREATE TABLE IF NOT EXISTS messages (
    id INT AUTO_INCREMENT PRIMARY KEY,
    sender VARCHAR(150) NOT NULL,
    receiver VARCHAR(150) NOT NULL,
    subject VARCHAR(255) NOT NULL,
    chat TEXT NOT NULL,
    category VARCHAR(50) NOT NULL DEFAULT 'other',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_messages_sender (sender),
    INDEX idx_messages_receiver (receiver),
    INDEX idx_messages_category (category)
) ENGINE=InnoDB;

-- 4. User Feedback Table
CREATE TABLE IF NOT EXISTS feedback (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_name VARCHAR(100) NOT NULL,
    user_email VARCHAR(150) NOT NULL,
    rating INT NOT NULL DEFAULT 5,
    comments TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

