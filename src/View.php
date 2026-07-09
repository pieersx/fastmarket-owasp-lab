<?php

declare(strict_types=1);

final class View
{
    public static function header(string $title): void
    {
        $user = Auth::user();
        echo '<!doctype html><html lang="es"><head><meta charset="utf-8">';
        echo '<meta name="viewport" content="width=device-width, initial-scale=1">';
        echo '<title>' . Security::e($title) . '</title>';
        echo '<link rel="stylesheet" href="/assets/app.css">';
        echo '</head><body><header class="topbar"><div><strong>FastMarket OWASP Lab</strong><span>Seguridad Web</span></div><nav>';
        echo '<a href="/">Inicio</a>';
        echo '<a href="/comments">Comentarios</a>';
        if ($user) {
            echo '<a href="/customer?id=' . (int) $user['id'] . '">Mi cuenta</a>';
            if ($user['role'] === 'admin') {
                echo '<a href="/admin/products">Admin productos</a><a href="/admin/logs">Logs</a>';
            }
            echo '<form class="inline" method="post" action="/logout">' . Csrf::field() . '<button>Cerrar sesión</button></form>';
        }
        echo '</nav></header><main class="container">';
        if (!empty($_GET['error'])) {
            echo '<div class="alert error">' . Security::e((string) $_GET['error']) . '</div>';
        }
        if (!empty($_GET['ok'])) {
            echo '<div class="alert ok">' . Security::e((string) $_GET['ok']) . '</div>';
        }
    }

    public static function footer(): void
    {
        echo '</main><footer class="footer">Laboratorio local educativo basado en OWASP. No usar contra sistemas reales.</footer></body></html>';
    }
}
