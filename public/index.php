<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/Config.php';
require_once __DIR__ . '/../src/Database.php';
require_once __DIR__ . '/../src/Security.php';
require_once __DIR__ . '/../src/Csrf.php';
require_once __DIR__ . '/../src/Auth.php';
require_once __DIR__ . '/../src/View.php';

Security::requireHttpsIfEnabled();
Security::configureSession();
Security::configureSecureHeaders();

$pdo = Database::connection();
$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

try {
    route($method, $path, $pdo);
} catch (Throwable $exception) {
    error_log('APP_ERROR: ' . $exception->getMessage());
    http_response_code(500);
    echo 'Ocurrió un error interno. Inténtelo nuevamente más tarde.';
}

function route(string $method, string $path, PDO $pdo): void
{
    if ($method === 'GET' && $path === '/health') {
        header('Content-Type: application/json');
        echo json_encode(['status' => 'ok', 'app' => 'FastMarket OWASP Lab'], JSON_THROW_ON_ERROR);
        return;
    }

    if ($method === 'GET' && $path === '/') {
        home($pdo);
        return;
    }

    if ($method === 'POST' && $path === '/register') {
        register($pdo);
        return;
    }

    if ($method === 'POST' && $path === '/login') {
        login();
        return;
    }

    if ($method === 'POST' && $path === '/logout') {
        Csrf::validate($_POST['csrf_token'] ?? null);
        Auth::logout();
        header('Location: /?ok=sesion_cerrada', true, 303);
        return;
    }

    if ($method === 'GET' && $path === '/comments') {
        commentsPage($pdo);
        return;
    }

    if ($method === 'POST' && $path === '/comments') {
        saveComment($pdo);
        return;
    }

    if ($method === 'GET' && $path === '/customer') {
        customerPage($pdo);
        return;
    }

    if ($method === 'GET' && $path === '/admin/products') {
        adminProducts($pdo);
        return;
    }

    if ($method === 'POST' && $path === '/admin/products') {
        updateProduct($pdo);
        return;
    }

    if ($method === 'POST' && $path === '/admin/upload') {
        uploadProductImage($pdo);
        return;
    }

    if ($method === 'GET' && $path === '/admin/logs') {
        adminLogs($pdo);
        return;
    }

    if ($method === 'GET' && $path === '/force-error') {
        throw new RuntimeException('Error técnico interno simulado para validar manejo seguro de errores.');
    }

    http_response_code(404);
    View::header('Página no encontrada');
    echo '<div class="card"><h1>404</h1><p>Ruta no encontrada.</p></div>';
    View::footer();
}

function home(PDO $pdo): void
{
    View::header('Inicio');
    $user = Auth::user();

    echo '<section class="card"><h1>FastMarket S.A.C. - Laboratorio OWASP</h1>';
    echo '<p>Aplicación PHP/MySQL con controles de seguridad: consultas parametrizadas, hash de contraseñas, sesiones seguras, autorización por roles, CSRF, validación de archivos, logs y manejo de errores.</p>';
    if ($user) {
        echo '<p>Sesión activa: <strong>' . Security::e($user['name']) . '</strong> <span class="badge">' . Security::e($user['role']) . '</span></p>';
    }
    echo '</section>';

    if (!$user) {
        echo '<div class="grid">';
        echo '<section class="card"><h2>Iniciar sesión</h2>';
        echo '<p><strong>Admin:</strong> admin@fastmarket.test / Admin12345!</p>';
        echo '<p><strong>Cliente:</strong> cliente1@fastmarket.test / Cliente12345!</p>';
        echo '<form method="post" action="/login">' . Csrf::field();
        echo '<label>Correo</label><input name="email" type="email" required maxlength="180">';
        echo '<label>Contraseña</label><input name="password" type="password" required maxlength="100">';
        echo '<button type="submit">Entrar</button></form></section>';

        echo '<section class="card"><h2>Registro seguro</h2>';
        echo '<form method="post" action="/register">' . Csrf::field();
        echo '<label>Nombre</label><input name="name" required minlength="2" maxlength="120">';
        echo '<label>Correo</label><input name="email" type="email" required maxlength="180">';
        echo '<label>Contraseña</label><input name="password" type="password" required minlength="8" maxlength="100">';
        echo '<button type="submit">Registrar</button></form></section>';
        echo '</div>';
    }

    echo '<section class="card"><h2>Productos</h2><table><thead><tr><th>ID</th><th>Producto</th><th>Descripción</th><th>Precio</th></tr></thead><tbody>';
    $products = $pdo->query('SELECT id, name, description, price FROM products ORDER BY id ASC')->fetchAll();
    foreach ($products as $product) {
        echo '<tr><td>' . (int) $product['id'] . '</td><td>' . Security::e($product['name']) . '</td><td>' . Security::e($product['description']) . '</td><td>S/ ' . number_format((float) $product['price'], 2) . '</td></tr>';
    }
    echo '</tbody></table></section>';

    View::footer();
}

function register(PDO $pdo): void
{
    Csrf::validate($_POST['csrf_token'] ?? null);

    $name = Security::cleanText($_POST['name'] ?? '', 120);
    $email = trim((string) ($_POST['email'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    if (mb_strlen($name) < 2 || !filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($password) < 8) {
        header('Location: /?error=datos_invalidos', true, 303);
        return;
    }

    $hash = password_hash($password, PASSWORD_DEFAULT);

    try {
        $stmt = $pdo->prepare('INSERT INTO users (name, email, password_hash, role, created_at) VALUES (:name, :email, :password_hash, :role, NOW())');
        $stmt->execute([
            ':name' => $name,
            ':email' => $email,
            ':password_hash' => $hash,
            ':role' => 'cliente',
        ]);
        Security::logEvent($pdo, (int) $pdo->lastInsertId(), 'USUARIO_REGISTRADO', 'Registro de nuevo cliente.');
        header('Location: /?ok=usuario_registrado', true, 303);
    } catch (PDOException $exception) {
        error_log('REGISTER_ERROR: ' . $exception->getMessage());
        header('Location: /?error=no_se_pudo_registrar', true, 303);
    }
}

function login(): void
{
    Csrf::validate($_POST['csrf_token'] ?? null);

    $email = trim((string) ($_POST['email'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        header('Location: /?error=credenciales_invalidas', true, 303);
        return;
    }

    if (!Auth::login($email, $password)) {
        header('Location: /?error=credenciales_invalidas', true, 303);
        return;
    }

    header('Location: /?ok=login_correcto', true, 303);
}

function commentsPage(PDO $pdo): void
{
    View::header('Comentarios');
    $user = Auth::user();

    if ($user) {
        echo '<section class="card"><h2>Nuevo comentario</h2>';
        echo '<form method="post" action="/comments">' . Csrf::field();
        echo '<label>Comentario</label><textarea name="comment" required maxlength="500"></textarea>';
        echo '<button type="submit">Guardar comentario</button></form></section>';
    } else {
        echo '<section class="card"><p>Inicia sesión para comentar.</p></section>';
    }

    echo '<section class="card"><h2>Comentarios publicados</h2>';
    $stmt = $pdo->query('SELECT c.comment, c.created_at, u.name FROM comments c INNER JOIN users u ON u.id = c.user_id ORDER BY c.created_at DESC LIMIT 20');
    $comments = $stmt->fetchAll();
    if (!$comments) {
        echo '<p>No hay comentarios.</p>';
    }
    foreach ($comments as $comment) {
        echo '<article class="card"><strong>' . Security::e($comment['name']) . '</strong>';
        echo '<p>' . nl2br(Security::e($comment['comment'])) . '</p>';
        echo '<small>' . Security::e($comment['created_at']) . '</small></article>';
    }
    echo '</section>';
    View::footer();
}

function saveComment(PDO $pdo): void
{
    $user = Auth::requireLogin();
    Csrf::validate($_POST['csrf_token'] ?? null);

    $comment = Security::cleanText($_POST['comment'] ?? '', 500);
    if ($comment === '') {
        header('Location: /comments?error=comentario_vacio', true, 303);
        return;
    }

    $stmt = $pdo->prepare('INSERT INTO comments (user_id, comment, created_at) VALUES (:user_id, :comment, NOW())');
    $stmt->execute([
        ':user_id' => (int) $user['id'],
        ':comment' => $comment,
    ]);

    Security::logEvent($pdo, (int) $user['id'], 'COMENTARIO_CREADO', 'Comentario registrado.');
    header('Location: /comments?ok=comentario_guardado', true, 303);
}

function customerPage(PDO $pdo): void
{
    $user = Auth::requireLogin();
    $customerId = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);

    if (!$customerId) {
        http_response_code(400);
        exit('Solicitud inválida.');
    }

    if ($user['role'] !== 'admin' && (int) $user['id'] !== (int) $customerId) {
        Security::logEvent($pdo, (int) $user['id'], 'ACCESO_DENEGADO', 'Intento de ver información de otro cliente.');
        http_response_code(403);
        exit('Acceso denegado. No puede visualizar información de otro cliente.');
    }

    $stmt = $pdo->prepare('SELECT id, name, email, role, created_at FROM users WHERE id = :id LIMIT 1');
    $stmt->execute([':id' => $customerId]);
    $customer = $stmt->fetch();

    if (!$customer) {
        http_response_code(404);
        exit('Cliente no encontrado.');
    }

    View::header('Cliente');
    echo '<section class="card"><h2>Información de cliente</h2>';
    echo '<p><strong>ID:</strong> ' . (int) $customer['id'] . '</p>';
    echo '<p><strong>Nombre:</strong> ' . Security::e($customer['name']) . '</p>';
    echo '<p><strong>Correo:</strong> ' . Security::e($customer['email']) . '</p>';
    echo '<p><strong>Rol:</strong> ' . Security::e($customer['role']) . '</p>';
    echo '<p><strong>Creado:</strong> ' . Security::e($customer['created_at']) . '</p>';
    echo '</section>';
    View::footer();
}

function adminProducts(PDO $pdo): void
{
    Auth::requireRole('admin');

    View::header('Admin productos');
    echo '<section class="card"><h2>Crear o actualizar producto</h2>';
    echo '<form method="post" action="/admin/products">' . Csrf::field();
    echo '<label>ID existente opcional</label><input name="id" type="number" min="1">';
    echo '<label>Nombre</label><input name="name" required maxlength="160">';
    echo '<label>Descripción</label><textarea name="description" maxlength="500"></textarea>';
    echo '<label>Precio</label><input name="price" type="number" step="0.01" min="0" required>';
    echo '<button type="submit">Guardar producto</button></form></section>';

    echo '<section class="card"><h2>Cargar imagen de producto</h2>';
    echo '<form method="post" action="/admin/upload" enctype="multipart/form-data">' . Csrf::field();
    echo '<label>ID del producto</label><input name="product_id" type="number" min="1" required>';
    echo '<label>Imagen permitida: JPG, PNG o WEBP, máximo 2MB</label><input name="image" type="file" accept="image/jpeg,image/png,image/webp" required>';
    echo '<button type="submit">Subir imagen</button></form></section>';

    echo '<section class="card"><h2>Productos existentes</h2><table><thead><tr><th>ID</th><th>Nombre</th><th>Precio</th><th>Imagen</th></tr></thead><tbody>';
    $products = $pdo->query('SELECT id, name, price, image_path FROM products ORDER BY id ASC')->fetchAll();
    foreach ($products as $product) {
        echo '<tr><td>' . (int) $product['id'] . '</td><td>' . Security::e($product['name']) . '</td><td>S/ ' . number_format((float) $product['price'], 2) . '</td><td>' . Security::e($product['image_path'] ?? 'Sin imagen') . '</td></tr>';
    }
    echo '</tbody></table></section>';
    View::footer();
}

function updateProduct(PDO $pdo): void
{
    $user = Auth::requireRole('admin');
    Csrf::validate($_POST['csrf_token'] ?? null);

    $id = filter_input(INPUT_POST, 'id', FILTER_VALIDATE_INT);
    $name = Security::cleanText($_POST['name'] ?? '', 160);
    $description = Security::cleanText($_POST['description'] ?? '', 500);
    $price = filter_input(INPUT_POST, 'price', FILTER_VALIDATE_FLOAT);

    if ($name === '' || $price === false || $price < 0) {
        header('Location: /admin/products?error=datos_invalidos', true, 303);
        return;
    }

    if ($id) {
        $stmt = $pdo->prepare('UPDATE products SET name = :name, description = :description, price = :price, updated_at = NOW() WHERE id = :id');
        $stmt->execute([
            ':name' => $name,
            ':description' => $description,
            ':price' => $price,
            ':id' => $id,
        ]);
        Security::logEvent($pdo, (int) $user['id'], 'PRODUCTO_ACTUALIZADO', 'Producto actualizado ID ' . $id . '.');
    } else {
        $stmt = $pdo->prepare('INSERT INTO products (name, description, price, created_by, created_at) VALUES (:name, :description, :price, :created_by, NOW())');
        $stmt->execute([
            ':name' => $name,
            ':description' => $description,
            ':price' => $price,
            ':created_by' => (int) $user['id'],
        ]);
        Security::logEvent($pdo, (int) $user['id'], 'PRODUCTO_CREADO', 'Producto creado ID ' . $pdo->lastInsertId() . '.');
    }

    header('Location: /admin/products?ok=producto_guardado', true, 303);
}

function uploadProductImage(PDO $pdo): void
{
    $user = Auth::requireRole('admin');
    Csrf::validate($_POST['csrf_token'] ?? null);

    $productId = filter_input(INPUT_POST, 'product_id', FILTER_VALIDATE_INT);
    if (!$productId) {
        header('Location: /admin/products?error=producto_invalido', true, 303);
        return;
    }

    if (!isset($_FILES['image']) || $_FILES['image']['error'] !== UPLOAD_ERR_OK) {
        header('Location: /admin/products?error=archivo_no_recibido', true, 303);
        return;
    }

    $file = $_FILES['image'];
    $maxSize = 2 * 1024 * 1024;
    $allowedExtensions = ['jpg', 'jpeg', 'png', 'webp'];
    $allowedMime = ['image/jpeg', 'image/png', 'image/webp'];

    if ($file['size'] > $maxSize) {
        header('Location: /admin/products?error=archivo_muy_grande', true, 303);
        return;
    }

    $extension = strtolower(pathinfo((string) $file['name'], PATHINFO_EXTENSION));
    if (!in_array($extension, $allowedExtensions, true)) {
        Security::logEvent($pdo, (int) $user['id'], 'ARCHIVO_RECHAZADO', 'Extensión no permitida: ' . $extension);
        header('Location: /admin/products?error=extension_no_permitida', true, 303);
        return;
    }

    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mime = $finfo->file((string) $file['tmp_name']);
    if (!in_array($mime, $allowedMime, true)) {
        Security::logEvent($pdo, (int) $user['id'], 'ARCHIVO_RECHAZADO', 'MIME no permitido: ' . $mime);
        header('Location: /admin/products?error=mime_no_permitido', true, 303);
        return;
    }

    $uploadDir = __DIR__ . '/../storage/uploads/products';
    if (!is_dir($uploadDir)) {
        mkdir($uploadDir, 0750, true);
    }

    $safeName = bin2hex(random_bytes(16)) . '.' . $extension;
    $finalPath = $uploadDir . '/' . $safeName;

    if (!move_uploaded_file((string) $file['tmp_name'], $finalPath)) {
        header('Location: /admin/products?error=no_se_pudo_guardar_archivo', true, 303);
        return;
    }

    $relativePath = 'storage/uploads/products/' . $safeName;
    $stmt = $pdo->prepare('UPDATE products SET image_path = :image_path, updated_at = NOW() WHERE id = :id');
    $stmt->execute([
        ':image_path' => $relativePath,
        ':id' => $productId,
    ]);

    Security::logEvent($pdo, (int) $user['id'], 'ARCHIVO_CARGADO', 'Imagen segura cargada para producto ID ' . $productId . '.');
    header('Location: /admin/products?ok=imagen_cargada', true, 303);
}

function adminLogs(PDO $pdo): void
{
    Auth::requireRole('admin');

    View::header('Logs de seguridad');
    echo '<section class="card"><h2>Eventos de seguridad</h2>';
    echo '<table><thead><tr><th>Fecha</th><th>Usuario</th><th>Evento</th><th>Descripción</th><th>IP</th></tr></thead><tbody>';
    $stmt = $pdo->query('SELECT l.created_at, l.event_type, l.description, l.ip, u.email FROM security_logs l LEFT JOIN users u ON u.id = l.user_id ORDER BY l.created_at DESC LIMIT 50');
    foreach ($stmt->fetchAll() as $log) {
        echo '<tr><td>' . Security::e($log['created_at']) . '</td><td>' . Security::e($log['email'] ?? 'No identificado') . '</td><td>' . Security::e($log['event_type']) . '</td><td>' . Security::e($log['description']) . '</td><td>' . Security::e($log['ip']) . '</td></tr>';
    }
    echo '</tbody></table></section>';
    View::footer();
}
