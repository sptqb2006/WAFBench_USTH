<?php
// Following the login redirect would accept the installer as a healthy site.
$context = stream_context_create(['http' => [
    'follow_location' => 0, 'timeout' => 2, 'ignore_errors' => true,
]]);
$body = @file_get_contents('http://127.0.0.1/wp-login.php', false, $context);
$headers = $http_response_header ?? [];
foreach ($headers as $header) {
    if (preg_match('~^Location:.*?/wp-admin/install\.php~i', $header)) {
        fwrite(STDERR, "WordPress setup required. Complete the local installer before testing.\n");
        exit(3);
    }
}
if (!preg_match('~^HTTP/\S+ 200\b~', $headers[0] ?? '') ||
    !is_string($body) || !str_contains($body, 'id="loginform"')) {
    fwrite(STDERR, "WordPress login form is not ready.\n");
    exit(1);
}
