#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost:8080}"
COOKIE_JAR="/tmp/fastmarket_cookie.txt"
rm -f "$COOKIE_JAR"

extract_csrf() {
  grep -oE 'name="csrf_token" value="[^"]+"' | sed -E 's/.*value="([^"]+)"/\1/' | head -n 1
}

pass() { echo "✅ $1"; }
fail() { echo "❌ $1"; exit 1; }

echo "== FastMarket OWASP Lab - Pruebas de seguridad =="
echo "URL: $BASE_URL"

HEALTH=$(curl -s "$BASE_URL/health")
echo "$HEALTH" | grep -q '"status":"ok"' && pass "Aplicación responde /health" || fail "La aplicación no responde"

HOME=$(curl -s -c "$COOKIE_JAR" "$BASE_URL/")
TOKEN=$(echo "$HOME" | extract_csrf)
[ -n "$TOKEN" ] && pass "Token CSRF presente en formulario" || fail "No se encontró CSRF"

SQLI_RESPONSE=$(curl -s -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
 "$BASE_URL/login" \
  -d "csrf_token=$TOKEN" \
  --data-urlencode "email=admin@fastmarket.test" \
  --data-urlencode "password=' OR '1'='1")

echo "$SQLI_RESPONSE" | grep -q 'login_correcto' && fail "SQL Injection permitió acceso" || pass "SQL Injection no permite acceso"

HOME=$(curl -s -c "$COOKIE_JAR" "$BASE_URL/")
TOKEN=$(echo "$HOME" | extract_csrf)
LOGIN=$(curl -s -L -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
 "$BASE_URL/login" \
  -d "csrf_token=$TOKEN" \
  --data-urlencode "email=cliente1@fastmarket.test" \
  --data-urlencode "password=Cliente12345!")
echo "$LOGIN" | grep -q 'Cliente Uno' && pass "Login cliente correcto" || fail "No se pudo iniciar sesión como cliente"

COMMENTS=$(curl -s -b "$COOKIE_JAR" -c "$COOKIE_JAR" "$BASE_URL/comments")
TOKEN=$(echo "$COMMENTS" | extract_csrf)
XSS_PAYLOAD='<script>alert("xss")</script>'
curl -s -L -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
 "$BASE_URL/comments" \
  -d "csrf_token=$TOKEN" \
  --data-urlencode "comment=$XSS_PAYLOAD" > /tmp/fastmarket_comments_result.html

curl -s -b "$COOKIE_JAR" "$BASE_URL/comments" > /tmp/fastmarket_comments_page.html
if grep -q '<script>alert("xss")</script>' /tmp/fastmarket_comments_page.html; then
  fail "XSS se renderizó como script real"
elif grep -q '&lt;script&gt;' /tmp/fastmarket_comments_page.html; then
  pass "XSS se muestra escapado como texto"
else
  pass "XSS no se ejecuta; revisar manualmente /comments"
fi

STATUS=$(curl -s -o /tmp/fastmarket_customer_2.html -w "%{http_code}" -b "$COOKIE_JAR" "$BASE_URL/customer?id=3")
[ "$STATUS" = "403" ] && pass "Broken Access Control bloqueado con 403" || fail "Se pudo acceder a datos de otro cliente: HTTP $STATUS"

HOME=$(curl -s -c "$COOKIE_JAR" "$BASE_URL/")
TOKEN=$(echo "$HOME" | extract_csrf)
ADMIN_LOGIN=$(curl -s -L -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
 "$BASE_URL/login" \
  -d "csrf_token=$TOKEN" \
  --data-urlencode "email=admin@fastmarket.test" \
  --data-urlencode "password=Admin12345!")
echo "$ADMIN_LOGIN" | grep -q 'Administrador FastMarket' && pass "Login admin correcto" || fail "No se pudo iniciar sesión como admin"

ADMIN_PAGE=$(curl -s -b "$COOKIE_JAR" "$BASE_URL/admin/products")
TOKEN=$(echo "$ADMIN_PAGE" | extract_csrf)
echo '<?php echo "malicioso"; ?>' > /tmp/archivo_no_permitido.php
UPLOAD_RESPONSE=$(curl -s -L -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
  -F "csrf_token=$TOKEN" \
  -F "product_id=1" \
  -F "image=@/tmp/archivo_no_permitido.php;type=application/x-php" \
  "$BASE_URL/admin/upload")

echo "$UPLOAD_RESPONSE" | grep -q 'extension_no_permitida\|mime_no_permitido' && pass "Carga de archivo PHP rechazada" || fail "El archivo PHP no fue rechazado"

# Intento de login fallido para registrar LOGIN_FALLIDO (evento de seguridad)
HOME=$(curl -s -c "$COOKIE_JAR" "$BASE_URL/")
TOKEN=$(echo "$HOME" | extract_csrf)
curl -s -o /dev/null -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
  --data-urlencode "csrf_token=$TOKEN" \
  --data-urlencode "email=admin@fastmarket.test" \
  --data-urlencode "password=ClaveIncorrecta123!" \
  "$BASE_URL/login"

LOGS=$(curl -s -b "$COOKIE_JAR" "$BASE_URL/admin/logs")
echo "$LOGS" | grep -q 'LOGIN_FALLIDO' && pass "Eventos de seguridad registrados" || fail "No se observan logs de seguridad"

echo "== Pruebas finalizadas =="
