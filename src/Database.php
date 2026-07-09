<?php

declare(strict_types=1);

require_once __DIR__ . '/Config.php';

final class Database
{
    private static ?PDO $connection = null;

    public static function connection(): PDO
    {
        if (self::$connection instanceof PDO) {
            return self::$connection;
        }

        $host = Config::env('DB_HOST', 'db');
        $port = Config::env('DB_PORT', '3306');
        $database = Config::env('DB_DATABASE', 'fastmarket');
        $username = Config::env('DB_USERNAME', 'fastmarket_user');
        $password = Config::env('DB_PASSWORD', 'fastmarket_pass');

        $dsn = "mysql:host={$host};port={$port};dbname={$database};charset=utf8mb4";

        try {
            self::$connection = new PDO($dsn, $username, $password, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
            ]);
        } catch (PDOException $exception) {
            error_log('DB_CONNECTION_ERROR: ' . $exception->getMessage());
            http_response_code(500);
            exit('Ocurrió un problema interno. Inténtelo nuevamente más tarde.');
        }

        return self::$connection;
    }
}
