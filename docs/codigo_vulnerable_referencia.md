# Código vulnerable de referencia y corrección aplicada

Este archivo sirve para explicar el antes y después en la exposición. Los fragmentos vulnerables son solo referencia académica; no forman parte de la aplicación ejecutable.

## 1. SQL Injection

### Antes vulnerable

```php
$sql = "SELECT * FROM users WHERE email = '$email' AND password = '$password'";
$result = mysqli_query($conn, $sql);
```

### Después corregido

```php
$stmt = $pdo->prepare('SELECT id, email, password_hash FROM users WHERE email = :email LIMIT 1');
$stmt->execute([':email' => $email]);
$user = $stmt->fetch();
```

## 2. XSS

### Antes vulnerable

```php
echo $_POST['comment'];
```

### Después corregido

```php
echo htmlspecialchars($comment, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
```

## 3. Broken Access Control

### Antes vulnerable

```php
$id = $_GET['id'];
$sql = "SELECT * FROM users WHERE id = $id";
```

### Después corregido

```php
if ($user['role'] !== 'admin' && (int) $user['id'] !== (int) $customerId) {
    http_response_code(403);
    exit('Acceso denegado.');
}
```

## 4. Contraseñas en texto plano

### Antes vulnerable

```php
INSERT INTO users (email, password) VALUES ($email, $password);
```

### Después corregido

```php
$hash = password_hash($password, PASSWORD_DEFAULT);
```

## 5. Carga de archivos

### Antes vulnerable

```php
move_uploaded_file($_FILES['image']['tmp_name'], 'uploads/' . $_FILES['image']['name']);
```

### Después corregido

```php
$extension = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
$mime = (new finfo(FILEINFO_MIME_TYPE))->file($file['tmp_name']);
```
