<?php
/**
 * 网站迁移远程体检接口
 * 仅从服务器端发起公开网络请求，检测 DNS、证书、HTTP、标题、图片 404、混合内容。
 * 不读取目标服务器文件、数据库或配置；内网/回环/保留地址禁止探测。
 */
header('Access-Control-Allow-Origin: *');
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate');

const MIGRATION_TIMEOUT = 12;
const MIGRATION_IMAGE_LIMIT = 30;
const MIGRATION_IMAGE_TIMEOUT = 8;
const MIGRATION_MAX_BODY = 2097152; // 首页最多读取 2MB

function migration_reply(int $code, array $data): void
{
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function migration_public_ip(string $ip): bool
{
    return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
}

function migration_normalize_url(string $raw): ?array
{
    $raw = trim($raw);
    if ($raw === '') return null;
    if (!preg_match('#^https?://#i', $raw)) $raw = 'https://' . $raw;

    $parts = parse_url($raw);
    if (!$parts || empty($parts['host'])) return null;

    $host = $parts['host'];
    if (!preg_match('/^[A-Za-z0-9.\-]+$/', $host)) return null;

    $scheme = strtolower($parts['scheme']);
    $port = isset($parts['port']) ? (int)$parts['port'] : ($scheme === 'https' ? 443 : 80);
    if ($port < 1 || $port > 65535) return null;

    $path = $parts['path'] ?? '/';
    if ($path === '') $path = '/';
    $query = isset($parts['query']) ? '?' . $parts['query'] : '';
    $fragment = isset($parts['fragment']) ? '#' . $parts['fragment'] : '';

    return [
        'scheme' => $scheme,
        'host' => $host,
        'port' => $port,
        'path' => $path,
        'query' => $query,
        'fragment' => $fragment,
        'url' => $scheme . '://' . $host . ($port === 80 || $port === 443 ? '' : ':' . $port) . $path . $query,
    ];
}

function migration_resolve(string $host): array
{
    $result = ['a' => [], 'aaaa' => [], 'cname' => '', 'error' => ''];

    if (filter_var($host, FILTER_VALIDATE_IP)) {
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) $result['a'][] = $host;
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) $result['aaaa'][] = $host;
        return $result;
    }

    $a = @dns_get_record($host, DNS_A);
    if (is_array($a)) {
        foreach ($a as $r) if (!empty($r['ip'])) $result['a'][] = $r['ip'];
    }
    $aaaa = @dns_get_record($host, DNS_AAAA);
    if (is_array($aaaa)) {
        foreach ($aaaa as $r) if (!empty($r['ipv6'])) $result['aaaa'][] = $r['ipv6'];
    }
    $cname = @dns_get_record($host, DNS_CNAME);
    if (is_array($cname) && !empty($cname[0]['target'])) $result['cname'] = $cname[0]['target'];

    if (!$result['a']) {
        $fallback = @gethostbyname($host);
        if ($fallback && $fallback !== $host && filter_var($fallback, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $result['a'][] = $fallback;
        }
    }

    $result['a'] = array_values(array_unique($result['a']));
    $result['aaaa'] = array_values(array_unique($result['aaaa']));
    if (!$result['a'] && !$result['aaaa']) {
        $result['error'] = '未解析到 A/AAAA 记录';
    }
    return $result;
}

function migration_guard_ips(array $dns): ?string
{
    foreach (array_merge($dns['a'], $dns['aaaa']) as $ip) {
        if (!migration_public_ip($ip)) {
            return '解析到内网、回环或保留地址，已阻止检测';
        }
    }
    return null;
}

function migration_resolve_reference(string $base, string $reference): ?string
{
    $reference = trim($reference);
    if ($reference === '') return null;
    if (preg_match('#^https?://#i', $reference)) return $reference;

    $baseParts = parse_url($base);
    if (!$baseParts || empty($baseParts['scheme']) || empty($baseParts['host'])) return null;
    $scheme = strtolower($baseParts['scheme']);
    $host = $baseParts['host'];
    $port = isset($baseParts['port']) ? ':' . $baseParts['port'] : '';
    $basePath = $baseParts['path'] ?? '/';

    if (str_starts_with($reference, '//')) {
        return $scheme . ':' . $reference;
    }

    $query = '';
    $fragment = '';
    if (str_contains($reference, '#')) {
        [$reference, $fragment] = explode('#', $reference, 2);
    }
    if (str_contains($reference, '?')) {
        [$reference, $query] = explode('?', $reference, 2);
        $query = '?' . $query;
    }

    if ($reference === '') {
        $path = $basePath;
    } elseif (str_starts_with($reference, '/')) {
        $path = $reference;
    } else {
        $directory = substr($basePath, 0, strrpos($basePath, '/') + 1);
        $path = $directory . $reference;
    }

    $segments = [];
    foreach (explode('/', $path) as $segment) {
        if ($segment === '' || $segment === '.') continue;
        if ($segment === '..') {
            array_pop($segments);
        } else {
            $segments[] = $segment;
        }
    }
    $normalizedPath = '/' . implode('/', $segments);
    if ($normalizedPath === '/') $normalizedPath = '/';

    return $scheme . '://' . $host . $port . $normalizedPath . $query . ($fragment !== '' ? '#' . $fragment : '');
}

function migration_safe_redirect_url(string $base, string $location): ?string
{
    $location = trim($location);
    if ($location === '') return null;
    $resolved = migration_resolve_reference($base, $location);
    if (!$resolved) return null;
    $parts = parse_url($resolved);
    if (!$parts || empty($parts['host']) || !in_array(strtolower($parts['scheme'] ?? ''), ['http', 'https'], true)) {
        return null;
    }
    $host = $parts['host'];
    if (!preg_match('/^[A-Za-z0-9.\-]+$/', $host)) return null;
    $dns = migration_resolve($host);
    if (migration_guard_ips($dns)) return null;
    return $resolved;
}

function migration_curl(string $url, array $options = []): array
{
    $maxBody = $options['max_body'] ?? MIGRATION_MAX_BODY;
    $timeout = $options['timeout'] ?? MIGRATION_TIMEOUT;
    $redirectCount = 0;
    $lastError = '';
    $lastErrno = 0;
    $start = microtime(true);

    for ($hop = 0; $hop <= 5; $hop++) {
        $ch = curl_init($url);
        $body = '';
        $headers = [];

        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT => 'Mozilla/5.0 (compatible; WebfixerMigrationCheck/1.0; +https://webtools.webfixer.cn/)',
            CURLOPT_HTTPHEADER => ['Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'],
            CURLOPT_WRITEFUNCTION => function ($ch, $chunk) use (&$body, $maxBody) {
                if (strlen($body) >= $maxBody) return 0;
                $body .= $chunk;
                return strlen($chunk);
            },
            CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$headers) {
                $len = strlen($line);
                $parts = explode(':', $line, 2);
                if (count($parts) === 2) {
                    $headers[strtolower(trim($parts[0]))] = trim($parts[1]);
                }
                return $len;
            },
        ]);

        curl_exec($ch);
        $info = curl_getinfo($ch);
        $errno = curl_errno($ch);
        $error = curl_error($ch);
        curl_close($ch);

        $status = (int)($info['http_code'] ?? 0);
        $lastError = $error;
        $lastErrno = $errno;

        if ($status >= 300 && $status < 400 && !empty($headers['location'])) {
            $next = migration_safe_redirect_url($url, $headers['location']);
            if (!$next) {
                $lastError = '重定向地址被安全策略拦截，或无法解析到公网地址';
                $status = 0;
                break;
            }
            $url = $next;
            $redirectCount++;
            continue;
        }

        $elapsed = round((microtime(true) - $start) * 1000);
        $ok = $status > 0;

        return [
            'ok' => $ok,
            'body' => is_string($body) ? $body : '',
            'headers' => $headers,
            'status' => $status,
            'url' => $info['url'] ?? $url,
            'redirect_count' => $redirectCount,
            'redirect_url' => $headers['location'] ?? '',
            'total_time_ms' => $elapsed,
            'errno' => $errno,
            'error' => $error,
            'content_type' => $info['content_type'] ?? '',
            'effective_ip' => $info['primary_ip'] ?? '',
        ];
    }

    return [
        'ok' => false,
        'body' => '',
        'headers' => [],
        'status' => 0,
        'url' => $url,
        'redirect_count' => $redirectCount,
        'redirect_url' => '',
        'total_time_ms' => round((microtime(true) - $start) * 1000),
        'errno' => $lastErrno,
        'error' => $lastError ?: '重定向次数过多',
        'content_type' => '',
        'effective_ip' => '',
    ];
}

function migration_certificate(string $host, int $port): array
{
    $result = [
        'checked' => false,
        'valid' => false,
        'subject' => '',
        'issuer' => '',
        'not_before' => '',
        'not_after' => '',
        'days_left' => null,
        'san' => [],
        'error' => '',
    ];

    $context = stream_context_create([
        'ssl' => [
            'capture_peer_cert' => true,
            'verify_peer' => true,
            'verify_peer_name' => true,
            'allow_self_signed' => false,
            'SNI_server_name' => $host,
        ],
    ]);

    $start = microtime(true);
    $fp = @stream_socket_client('ssl://' . $host . ':' . $port, $errno, $errstr, 8, STREAM_CLIENT_CONNECT, $context);
    $result['elapsed_ms'] = round((microtime(true) - $start) * 1000);

    if (!$fp) {
        $result['error'] = $errstr ?: ('SSL 连接失败，错误码 ' . $errno);
        return $result;
    }

    $params = stream_context_get_options($context);
    $cert = $params['ssl']['peer_certificate'] ?? null;
    if (!$cert) {
        fclose($fp);
        $result['error'] = '未获取到证书';
        return $result;
    }

    $info = openssl_x509_parse($cert);
    fclose($fp);
    if (!$info) {
        $result['error'] = '证书解析失败';
        return $result;
    }

    $result['checked'] = true;
    $result['subject'] = $info['name'] ?? '';
    $result['issuer'] = $info['issuer']['CN'] ?? ($info['issuer']['O'] ?? '');
    $result['not_before'] = date('Y-m-d H:i:s', $info['validFrom_time_t'] ?? 0);
    $result['not_after'] = date('Y-m-d H:i:s', $info['validTo_time_t'] ?? 0);
    $result['days_left'] = isset($info['validTo_time_t']) ? (int)floor(($info['validTo_time_t'] - time()) / 86400) : null;
    $result['san'] = [];
    if (!empty($info['extensions']['subjectAltName'])) {
        $san = $info['extensions']['subjectAltName'];
        foreach (explode(',', $san) as $item) {
            $item = trim($item);
            if (preg_match('/^(?:DNS|IP):(.+)$/i', $item, $m)) $result['san'][] = $m[1];
        }
    }

    $now = time();
    $result['valid'] = !empty($info['validFrom_time_t']) && !empty($info['validTo_time_t'])
        && $info['validFrom_time_t'] <= $now && $info['validTo_time_t'] >= $now;
    return $result;
}

function migration_extract_title(string $html): string
{
    if (!preg_match('/<title[^>]*>(.*?)<\/title>/is', $html, $m)) return '';
    return trim(html_entity_decode(strip_tags($m[1]), ENT_QUOTES, 'UTF-8'));
}

function migration_extract_meta(string $html, string $name): string
{
    if (!preg_match('/<meta\b[^>]*\b(?:name|property)=["\']' . preg_quote($name, '/') . '["\'][^>]*>/i', $html, $m)) return '';
    if (!preg_match('/content=["\'](.*?)["\']/is', $m[0], $c)) return '';
    return trim(html_entity_decode($c[1], ENT_QUOTES, 'UTF-8'));
}

function migration_resolve_url(string $base, string $src): ?string
{
    $src = trim(html_entity_decode($src, ENT_QUOTES, 'UTF-8'));
    if ($src === '' || preg_match('/^(?:javascript|data|mailto|tel|blob):/i', $src)) return null;
    return migration_resolve_reference($base, $src);
}

function migration_collect_images(string $html, string $baseUrl): array
{
    $urls = [];
    if (!preg_match_all('/<img\b[^>]*\bsrc=["\']([^"\']+)["\']/i', $html, $m)) return [];
    foreach ($m[1] as $src) {
        $u = migration_resolve_url($baseUrl, $src);
        if ($u && preg_match('/^https?:\/\//i', $u)) $urls[$u] = true;
    }
    return array_slice(array_keys($urls), 0, MIGRATION_IMAGE_LIMIT);
}

function migration_collect_mixed(string $html, string $baseUrl): array
{
    $items = [];
    $patterns = [
        '/<(?:img|script|link|iframe|audio|video|source|object|embed)\b[^>]*\b(?:src|href)=["\'](http:\/\/[^"\']+)["\']/i',
        '/<(?:img|script|link|iframe|audio|video|source|object|embed)\b[^>]*\b(?:src|href)=["\']([^"\']+)["\'][^>]*>/i',
    ];
    foreach ($patterns as $pi => $pattern) {
        if (!preg_match_all($pattern, $html, $m)) continue;
        foreach ($m[1] as $raw) {
            $u = migration_resolve_url($baseUrl, $raw);
            if (!$u) continue;
            $parts = parse_url($u);
            if (($parts['scheme'] ?? '') === 'http') {
                $items[$u] = true;
            }
        }
    }
    return array_slice(array_keys($items), 0, 50);
}

function migration_check_images(array $urls): array
{
    if (!$urls) return ['total' => 0, 'checked' => 0, 'broken' => [], 'errors' => []];

    $mh = curl_multi_init();
    $handles = [];
    foreach ($urls as $i => $url) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_NOBODY => false,
            CURLOPT_RANGE => '0-2047',
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 4,
            CURLOPT_TIMEOUT => MIGRATION_IMAGE_TIMEOUT,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT => 'Mozilla/5.0 (compatible; WebfixerMigrationCheck/1.0)',
            CURLOPT_WRITEFUNCTION => function () { return 0; },
        ]);
        curl_multi_add_handle($mh, $ch);
        $handles[$i] = [$ch, $url];
    }

    do {
        $status = curl_multi_exec($mh, $running);
        if ($running) curl_multi_select($mh, 1.0);
    } while ($running && $status === CURLM_OK);

    $broken = [];
    $errors = [];
    $checked = 0;
    foreach ($handles as $i => [$ch, $url]) {
        $checked++;
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch);
        $error = curl_error($ch);
        if (($errno && $errno !== 23) || $code === 0) {
            $errors[] = ['url' => $url, 'message' => $error ?: '请求失败'];
        } elseif ($code >= 400) {
            $broken[] = ['url' => $url, 'status' => $code];
        }
        curl_multi_remove_handle($mh, $ch);
        curl_close($ch);
    }
    curl_multi_close($mh);

    return [
        'total' => count($urls),
        'checked' => $checked,
        'broken' => $broken,
        'errors' => $errors,
        'limit' => MIGRATION_IMAGE_LIMIT,
    ];
}

function migration_issue(string $level, string $title, string $detail = '', string $fix = ''): array
{
    return ['level' => $level, 'title' => $title, 'detail' => $detail, 'fix' => $fix];
}

$input = migration_normalize_url($_GET['url'] ?? ($_GET['host'] ?? ''));
if (!$input) {
    migration_reply(400, ['success' => false, 'message' => '请输入正确的域名或完整网址，例如 https://example.com']);
}

$dns = migration_resolve($input['host']);
$guard = migration_guard_ips($dns);
if ($guard) {
    migration_reply(400, ['success' => false, 'message' => $guard]);
}

$issues = [];
$checks = [];

$dnsOk = !empty($dns['a']) || !empty($dns['aaaa']);
$checks['dns'] = [
    'status' => $dnsOk ? 'pass' : 'fail',
    'a' => $dns['a'],
    'aaaa' => $dns['aaaa'],
    'cname' => $dns['cname'],
    'error' => $dns['error'],
];
if (!$dnsOk) $issues[] = migration_issue('fail', 'DNS 解析失败', $dns['error'], '检查域名拼写、解析记录和服务器是否已绑定域名。');

if ($input['scheme'] === 'https') {
    $cert = migration_certificate($input['host'], $input['port']);
    $checks['certificate'] = $cert;
    if (!$cert['checked']) {
        $issues[] = migration_issue('fail', 'SSL 证书检测失败', $cert['error'], '确认 443 端口开放、证书已部署且证书链完整。');
    } elseif (!$cert['valid']) {
        $issues[] = migration_issue('fail', 'SSL 证书无效或已过期', '到期时间：' . $cert['not_after'], '续签证书并部署完整证书链。');
    } elseif ($cert['days_left'] !== null && $cert['days_left'] <= 30) {
        $issues[] = migration_issue('warn', '证书即将到期', '剩余 ' . $cert['days_left'] . ' 天，到期时间：' . $cert['not_after'], '尽快续签，避免网站出现安全警告。');
    }
} else {
    $checks['certificate'] = ['checked' => false, 'status' => 'skip'];
    $issues[] = migration_issue('warn', '当前使用 HTTP 访问', '未检测到 HTTPS 证书。', '建议配置 SSL 证书并将 HTTP 301 跳转到 HTTPS。');
}

$home = migration_curl($input['url']);
$checks['http'] = [
    'status' => $home['status'] >= 200 && $home['status'] < 400 ? 'pass' : 'fail',
    'final_url' => $home['url'],
    'http_code' => $home['status'],
    'redirect_count' => $home['redirect_count'],
    'redirect_url' => $home['redirect_url'],
    'elapsed_ms' => $home['total_time_ms'],
    'content_type' => $home['content_type'],
    'error' => $home['error'],
];
if (!$home['ok'] || $home['status'] === 0) {
    $issues[] = migration_issue('fail', '首页无法访问', $home['error'] ?: 'HTTP 状态码为 0', '检查 Web 服务、防火墙、安全组、域名解析和站点绑定。');
} elseif ($home['status'] >= 400) {
    $issues[] = migration_issue('fail', '首页返回 HTTP ' . $home['status'], '最终地址：' . $home['url'], '检查伪静态、首页文件、站点配置和错误日志。');
}

$redirect = ['checked' => false, 'http_to_https' => null, 'www_redirect' => null];
if ($input['scheme'] === 'http') {
    $httpsUrl = 'https://' . $input['host'] . ($input['port'] === 80 ? '' : ':' . $input['port']) . $input['path'] . $input['query'];
    $https = migration_curl($httpsUrl, ['timeout' => 10]);
    $redirect['checked'] = true;
    $redirect['http_to_https'] = [
        'status' => $https['status'],
        'final_url' => $https['url'],
        'redirect_count' => $https['redirect_count'],
    ];
    if ($https['status'] >= 200 && $https['status'] < 400 && stripos($https['url'], 'https://') === 0) {
        $redirect['http_to_https']['ok'] = true;
    } else {
        $redirect['http_to_https']['ok'] = false;
        $issues[] = migration_issue('warn', 'HTTP 未稳定跳转到 HTTPS', 'HTTPS 请求状态：' . ($https['status'] ?: '失败'), '在 Nginx/Apache/宝塔中配置 301 跳转。');
    }
}
$checks['redirect'] = $redirect;

$title = '';
$description = '';
$html = '';
if ($home['ok'] && $home['status'] >= 200 && $home['status'] < 400) {
    $html = $home['body'];
    $title = migration_extract_title($html);
    $description = migration_extract_meta($html, 'description');
}
$checks['seo'] = [
    'title' => $title,
    'description' => $description,
    'title_length' => mb_strlen($title, 'UTF-8'),
    'description_length' => mb_strlen($description, 'UTF-8'),
];
if ($html !== '') {
    if ($title === '') $issues[] = migration_issue('warn', '缺少页面标题', '首页未检测到 <title>。', '补充唯一、简洁的页面标题。');
    elseif (mb_strlen($title, 'UTF-8') > 60) $issues[] = migration_issue('warn', '页面标题偏长', '当前 ' . mb_strlen($title, 'UTF-8') . ' 个字符。', '建议控制在 30-60 个字符。');
    if ($description === '') $issues[] = migration_issue('warn', '缺少 meta description', '首页未检测到描述信息。', '补充 70-160 字的页面描述。');
}

$images = ['total' => 0, 'checked' => 0, 'broken' => [], 'errors' => [], 'limit' => MIGRATION_IMAGE_LIMIT];
if ($html !== '') {
    $imgUrls = migration_collect_images($html, $home['url']);
    $images = migration_check_images($imgUrls);
    if (!empty($images['broken'])) {
        $issues[] = migration_issue('fail', '发现 ' . count($images['broken']) . ' 张图片返回 4xx/5xx', '已检测 ' . $images['checked'] . ' 张，最多检测 ' . MIGRATION_IMAGE_LIMIT . ' 张。', '修复图片路径、上传缺失文件，或批量替换旧域名。');
    }
}
$checks['images'] = $images;

$mixed = [];
if ($html !== '' && $input['scheme'] === 'https') {
    $mixed = migration_collect_mixed($html, $home['url']);
    if ($mixed) {
        $issues[] = migration_issue('fail', '发现 ' . count($mixed) . ' 个 HTTP 混合内容资源', '包括图片、脚本、样式、iframe 等，最多列出 50 个。', '将资源地址改为 HTTPS 或使用协议相对地址 //，并检查数据库中的旧域名。');
    }
}
$checks['mixed_content'] = [
    'count' => count($mixed),
    'items' => $mixed,
];

$securityHeaders = [];
foreach (['strict-transport-security', 'x-content-type-options', 'x-frame-options', 'content-security-policy', 'referrer-policy'] as $key) {
    $securityHeaders[$key] = $home['headers'][$key] ?? '';
}
$checks['security_headers'] = $securityHeaders;
if ($home['ok'] && $home['status'] < 400) {
    if (empty($securityHeaders['strict-transport-security']) && $input['scheme'] === 'https') {
        $issues[] = migration_issue('warn', '缺少 HSTS 响应头', '未检测到 Strict-Transport-Security。', '确认 HTTPS 稳定后可在服务器配置 HSTS。');
    }
    if (empty($securityHeaders['x-content-type-options'])) {
        $issues[] = migration_issue('warn', '缺少 X-Content-Type-Options', '建议设置为 nosniff。', '可在 Nginx/Apache 或安全插件中添加。');
    }
}

$failCount = count(array_filter($issues, fn($i) => $i['level'] === 'fail'));
$warnCount = count(array_filter($issues, fn($i) => $i['level'] === 'warn'));
$score = max(0, 100 - $failCount * 18 - $warnCount * 7);

migration_reply(200, [
    'success' => true,
    'target' => $input,
    'generated_at' => date('Y-m-d H:i:s'),
    'score' => $score,
    'summary' => [
        'fail' => $failCount,
        'warn' => $warnCount,
        'pass' => max(0, count($checks) - $failCount - $warnCount),
    ],
    'checks' => $checks,
    'issues' => $issues,
    'server_side_note' => '数据库旧域名替换、文件权限、PHP/服务器错误日志无法通过公网检测，需下载服务器自查脚本在目标站点运行。',
]);
