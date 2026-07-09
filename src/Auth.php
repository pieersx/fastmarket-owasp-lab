<?php

declare(strict_types=1);

final class Auth
{
    public static function user(): ?array
    {
        if (empty($_SESSION['user_id'])) {
            return null;
        }

        $pdo = Database::connection();
        $stmt = $pdo->prepare('SELECT id, name, email, role FROM users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => (int) $_SESSION['user_id']]);
        $user = $stmt->fetch();

        return $user ?: null;
    }

    public static function check(): bool
    {
        return self::user() !== null;
    }

    public static function requireLogin(): array
    {
        $user = self::user();
        if (!$user) {
            header('Location: /?error=login_required');
            exit;
        }
        return $user;
    }

    public static function requireRole(string $role): array
    {
        $user = self::requireLogin();
        if ($user['role'] !== $role) {
            http_response_code(403);
            exit('Acceso denegado. No tiene permisos para esta operación.');
        }
        return $user;
    }

    public static function login(string $email, string $password): bool
    {
        $pdo = Database::connection();
        $stmt = $pdo->prepare('SELECT id, name, email, password_hash, role, failed_login_attempts, locked_until FROM users WHERE email = :email LIMIT 1');
        $stmt->execute([':email' => $email]);
        $user = $stmt->fetch();

        if (!$user) {
            Security::logEvent($pdo, null, 'LOGIN_FALLIDO', 'Correo no registrado: ' . $email);
            return false;
        }

        if (!empty($user['locked_until']) && strtotime((string) $user['locked_until']) > time()) {
            Security::logEvent($pdo, (int) $user['id'], 'LOGIN_BLOQUEADO', 'Cuenta temporalmente bloqueada.');
            return false;
        }

        if (!password_verify($password, $user['password_hash'])) {
            self::registerFailedAttempt($pdo, (int) $user['id'], (int) $user['failed_login_attempts']);
            return false;
        }

        $pdo->prepare('UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = :id')
            ->execute([':id' => (int) $user['id']]);

        session_regenerate_id(true);
        $_SESSION['user_id'] = (int) $user['id'];
        $_SESSION['role'] = $user['role'];
        unset($_SESSION['csrf_token']);

        Security::logEvent($pdo, (int) $user['id'], 'LOGIN_EXITOSO', 'Inicio de sesión correcto.');
        return true;
    }

    private static function registerFailedAttempt(PDO $pdo, int $userId, int $currentAttempts): void
    {
        $newAttempts = $currentAttempts + 1;
        $lockedUntil = null;

        if ($newAttempts >= 5) {
            $lockedUntil = date('Y-m-d H:i:s', time() + 15 * 60);
        }

        $stmt = $pdo->prepare('UPDATE users SET failed_login_attempts = :attempts, locked_until = :locked_until WHERE id = :id');
        $stmt->execute([
            ':attempts' => $newAttempts,
            ':locked_until' => $lockedUntil,
            ':id' => $userId,
        ]);

        Security::logEvent($pdo, $userId, 'LOGIN_FALLIDO', 'Contraseña incorrecta. Intento ' . $newAttempts . '.');
    }

    public static function logout(): void
    {
        $pdo = Database::connection();
        $userId = $_SESSION['user_id'] ?? null;
        if ($userId) {
            Security::logEvent($pdo, (int) $userId, 'LOGOUT', 'Cierre de sesión.');
        }

        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
        }
        session_destroy();
    }
}
