# Evidencias antes y después de aplicar controles

## Contexto

El caso práctico indica vulnerabilidades como SQL Injection, XSS, Broken Access Control, sesiones inseguras, carga de archivos sin validación, configuración insegura, falta de HTTPS, ausencia de logs, contraseñas en texto plano y formularios sin validación.

Este proyecto implementa la versión corregida. Las evidencias se obtienen ejecutando `tests/run_security_tests.sh` contra el entorno local.

## Tabla de evidencias

| Prueba | Antes de corregir | Después con este proyecto | Evidencia esperada |
|---|---|---|---|
| SQL Injection | El login podía usar consultas concatenadas. | El login usa PDO con parámetros `:email`. | `✅ SQL Injection no permite acceso`. |
| XSS | El comentario se mostraba sin escape. | La salida usa `htmlspecialchars`. | `✅ XSS se muestra escapado como texto`. |
| Broken Access Control | Cambiar el ID en la URL permitía ver otro cliente. | El servidor compara usuario autenticado, rol e ID solicitado. | `✅ Broken Access Control bloqueado con 403`. |
| Sesiones inseguras | Cookies sin atributos de seguridad. | Se configura `HttpOnly`, `SameSite=Strict` y opción `Secure`. | Revisar cookie `FASTMARKET_SESSION`. |
| Carga de archivos | Se aceptaba cualquier archivo. | Se valida extensión, MIME, tamaño y se renombra. | `✅ Carga de archivo PHP rechazada`. |
| Errores técnicos | Se mostraban errores SQL. | Se registra el error y se muestra mensaje genérico. | Mensaje: `Ocurrió un error interno...`. |
| Ausencia de logs | No había trazabilidad. | Se registran login fallido, login exitoso, acceso denegado, subida rechazada, etc. | `✅ Eventos de seguridad registrados`. |
| Contraseñas texto plano | La contraseña era visible en BD. | La columna `password_hash` almacena hash seguro. | En MySQL solo se observa hash. |

## Capturas sugeridas para el informe

1. Pantalla inicial del sistema funcionando.
2. Resultado del script de pruebas con checks verdes.
3. Intento de acceso a `/customer?id=3` como cliente 1 mostrando HTTP 403.
4. Comentario con etiqueta `<script>` visualizado como texto escapado.
5. Carga de archivo `.php` rechazada.
6. Tabla `security_logs` con eventos registrados.
