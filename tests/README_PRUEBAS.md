# Pruebas de seguridad locales

Estas pruebas se ejecutan únicamente contra el entorno local `http://localhost:8080`.
No deben usarse contra sistemas reales.

## Ejecución

```bash
docker compose up -d --build
bash tests/run_security_tests.sh
```

## Pruebas incluidas

| ID | Control validado | Resultado esperado |
|---|---|---|
| P01 | `/health` | La aplicación responde correctamente. |
| P02 | CSRF | Los formularios contienen token CSRF. |
| P03 | SQL Injection en login | El acceso no se permite. |
| P04 | XSS en comentarios | El contenido se muestra escapado como texto. |
| P05 | Broken Access Control | Un cliente no puede ver datos de otro cliente; devuelve HTTP 403. |
| P06 | Autenticación de administrador | El admin puede ingresar con credenciales válidas. |
| P07 | Carga de archivos | Se rechaza un archivo `.php`. |
| P08 | Logging | Se registran eventos de seguridad. |
