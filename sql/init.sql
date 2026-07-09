CREATE DATABASE IF NOT EXISTS fastmarket CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE fastmarket;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    email VARCHAR(180) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('cliente','admin') NOT NULL DEFAULT 'cliente',
    failed_login_attempts INT NOT NULL DEFAULT 0,
    locked_until DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NULL ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_users_email (email),
    INDEX idx_users_role (role)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS products (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(160) NOT NULL,
    description TEXT NULL,
    price DECIMAL(10,2) NOT NULL,
    image_path VARCHAR(255) NULL,
    created_by INT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NULL ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_products_user FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS comments (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    comment TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_comments_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_comments_user (user_id),
    INDEX idx_comments_created_at (created_at)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS security_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    event_type VARCHAR(120) NOT NULL,
    description TEXT NOT NULL,
    ip VARCHAR(45) NOT NULL,
    user_agent TEXT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_logs_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_logs_user_id (user_id),
    INDEX idx_logs_event_type (event_type),
    INDEX idx_logs_created_at (created_at)
) ENGINE=InnoDB;

-- Contraseñas de prueba:
-- admin@fastmarket.test / Admin12345!
-- cliente1@fastmarket.test / Cliente12345!
-- cliente2@fastmarket.test / Cliente12345!
INSERT INTO users (name, email, password_hash, role) VALUES
('Administrador FastMarket', 'admin@fastmarket.test', '$2y$10$O7qn9eJT0rawBk2uE.MNj.w.Ib6cmkf2PlnoKWo3uxdRehFBgXco2', 'admin'),
('Cliente Uno', 'cliente1@fastmarket.test', '$2y$10$89bUarGlsb1RJqo89/A7q.oLpi5q7a9CtU5SFA5sWEFB2N93Aj98C', 'cliente'),
('Cliente Dos', 'cliente2@fastmarket.test', '$2y$10$89bUarGlsb1RJqo89/A7q.oLpi5q7a9CtU5SFA5sWEFB2N93Aj98C', 'cliente')
ON DUPLICATE KEY UPDATE email = VALUES(email);

INSERT INTO products (name, description, price, created_by) VALUES
('Arroz superior 5kg', 'Producto de primera necesidad.', 19.90, 1),
('Aceite vegetal 1L', 'Producto para cocina.', 8.50, 1),
('Leche evaporada', 'Producto lácteo.', 4.20, 1)
ON DUPLICATE KEY UPDATE name = VALUES(name);
