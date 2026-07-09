# FastMarket OWASP Lab

Proyecto completo para el caso práctico 10: Técnicas OWASP de Seguridad Web.

Incluye:

- Aplicación web en PHP.
- Base de datos MySQL.
- Docker y Docker Compose.
- Consultas parametrizadas con PDO.
- Hash de contraseñas.
- Control de sesión seguro.
- CSRF.
- Autorización por roles.
- Validación de archivos.
- Manejo seguro de errores.
- Sistema de logs.
- Pruebas locales de seguridad.

## Estructura

```text
fastmarket-owasp-lab/
├── apache/000-default.conf
├── docker-compose.yml
├── Dockerfile
├── docs/
│   ├── codigo_vulnerable_referencia.md
│   └── evidencias_antes_despues.md
├── public/
│   ├── .htaccess
│   ├── assets/app.css
│   └── index.php
├── sql/init.sql
├── src/
│   ├── Auth.php
│   ├── Config.php
│   ├── Csrf.php
│   ├── Database.php
│   ├── Security.php
│   └── View.php
├── storage/
│   ├── logs/
│   └── uploads/
└── tests/
    ├── README_PRUEBAS.md
    └── run_security_tests.sh
```

## Requisitos

- Docker Desktop.
- Docker Compose.
- Navegador web.

## Instalación y ejecución

```bash
cd fastmarket-owasp-lab
cp .env.example .env
# En Windows puedes copiar el archivo manualmente si no tienes cp.
docker compose up -d --build
```

Abrir en el navegador:

```text
http://localhost:8080
```

## Usuarios de prueba

| Rol | Correo | Contraseña |
|---|---|---|
| Administrador | admin@fastmarket.test | Admin12345! |
| Cliente 1 | cliente1@fastmarket.test | Cliente12345! |
| Cliente 2 | cliente2@fastmarket.test | Cliente12345! |

## Pruebas de seguridad

Con la aplicación levantada:

```bash
bash tests/run_security_tests.sh
```

Resultado esperado: todos los controles deben salir con `✅`.

## Base de datos

La base de datos se crea automáticamente desde:

```text
sql/init.sql
```

Tablas principales:

- `users`
- `products`
- `comments`
- `security_logs`

## Nota sobre HTTPS

En local se ejecuta por HTTP para facilitar la prueba en aula. Para producción, se debe usar TLS real con Nginx/Apache/reverse proxy y configurar:

```env
FORCE_HTTPS=true
SESSION_SECURE=true
```

## Relación con OWASP

El proyecto corrige los casos del enunciado:

- SQL Injection.
- XSS.
- Broken Access Control.
- Cookies inseguras.
- Carga de archivos sin validación.
- Configuración insegura.
- Falta de HTTPS.
- Ausencia de logs.
- Contraseñas en texto plano.
- Formularios sin validación.
