<?php

declare(strict_types=1);

final class Security
{
    public static function e(?string $value): string
    {
        return htmlspecialchars($value ?? '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    public static function cleanText(string $value, int $maxLength = 255): string
    {
        $value = trim($value);
        $value = preg_replace('/[\x00-\x1F\x7F]/u', '', $value) ?? '';
        $value = mb_substr($value, 0, $maxLength, 'UTF-8');
        return $value;
    }

    public static function requireHttpsIfEnabled(): void
    {
        $forceHttps = Config::bool('FORCE_HTTPS', false);
        $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');

        if ($forceHttps && !$isHttps) {
            $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
            $uri = $_SERVER['REQUEST_URI'] ?? '/';
            header('Location: https://' . $host . $uri, true, 301);
            exit;
        }
    }

    public static function configureSecureHeaders(): void
    {
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
    }

    public static function configureSession(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }

        $secureCookie = Config::bool('SESSION_SECURE', false);

        session_set_cookie_params([
            'lifetime' => 0,
            'path' => '/',
            'domain' => '',
            'secure' => $secureCookie,
            'httponly' => true,
            'samesite' => 'Strict',
        ]);

        session_name('FASTMARKET_SESSION');
        session_start();
    }

    public static function logEvent(PDO $pdo, ?int $userId, string $eventType, string $description): void
    {
        try {
            $stmt = $pdo->prepare(
                'INSERT INTO security_logs (user_id, event_type, description, ip, user_agent, created_at)
                 VALUES (:user_id, :event_type, :description, :ip, :user_agent, NOW())'
            );
            $stmt->execute([
                ':user_id' => $userId,
                ':event_type' => mb_substr($eventType, 0, 120, 'UTF-8'),
                ':description' => mb_substr($description, 0, 1000, 'UTF-8'),
                ':ip' => $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0',
                ':user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? 'UNKNOWN',
            ]);
        } catch (Throwable $exception) {
            error_log('SECURITY_LOG_ERROR: ' . $exception->getMessage());
        }
    }
}
