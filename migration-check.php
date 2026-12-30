<?php
/**
 * 网站迁移远程体检接口 v1.2
 *
 * 两种模式：
 * 1. 快速体检（默认）：只检测首页 —— DNS、SSL 证书、HTTP 状态、跳转、标题描述、
 *    首页图片 404、混合内容、安全响应头。
 * 2. 爬站体检（mode=crawl）：从首页开始爬取站内链接（自动读取 sitemap），
 *    逐页检测旧域名残留、404/500 页面、跳转、混合内容，并识别 CMS 类型。
 *
 * 说明：本接口只从服务器端发起公开网络请求，不读取目标服务器文件、数据库或配置；
 * 内网、回环、保留地址一律拒绝探测；爬取范围限制在目标站点同一主机内。
 */

header('Access-Control-Allow-Origin: *');
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate');

// 爬站模式耗时较长，尽量放开执行时间限制（部分主机禁用了该函数，忽略即可）。
@set_time_limit(120);
@ini_set('memory_limit', '256M');

const MIGRATION_TIMEOUT = 12;
const MIGRATION_IMAGE_LIMIT = 30;
const MIGRATION_IMAGE_TIMEOUT = 8;
const MIGRATION_MAX_BODY = 2097152; // 首页最多读取 2MB

/** 爬站参数 */
const CRAWL_DEFAULT_PAGES = 20;
const CRAWL_MAX_PAGES = 80;
const CRAWL_DEFAULT_DEPTH = 3;
const CRAWL_CONCURRENCY = 6;
const CRAWL_PAGE_TIMEOUT = 8;
const CRAWL_PAGE_BODY = 1048576; // 单页最多读取 1MB
const CRAWL_TIME_BUDGET = 22; // 总耗时上限（秒），超时后返回已采集结果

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

    return [
        'scheme' => $scheme,
        'host' => $host,
        'port' => $port,
        'path' => $path,
        'query' => $query,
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
            CURLOPT_ENCODING => '',
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT => 'Mozilla/5.0 (compatible; WebfixerMigrationCheck/1.2; +https://webtools.webfixer.cn/)',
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

        return [
            'ok' => $status > 0,
            'body' => is_string($body) ? $body : '',
            'headers' => $headers,
            'status' => $status,
            'url' => $info['url'] ?? $url,
            'redirect_count' => $redirectCount,
            'redirect_url' => $headers['location'] ?? '',
            'total_time_ms' => round((microtime(true) - $start) * 1000),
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
    if (!empty($info['extensions']['subjectAltName'])) {
        foreach (explode(',', $info['extensions']['subjectAltName']) as $item) {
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
    $pattern = '/<(?:img|script|link|iframe|audio|video|source|object|embed)\b[^>]*\b(?:src|href)=["\']([^"\']+)["\']/i';
    if (preg_match_all($pattern, $html, $m)) {
        foreach ($m[1] as $raw) {
            $u = migration_resolve_url($baseUrl, $raw);
            if (!$u) continue;
            $parts = parse_url($u);
            if (($parts['scheme'] ?? '') === 'http') $items[$u] = true;
        }
    }
    return array_slice(array_keys($items), 0, 50);
}

function migration_check_images(array $urls): array
{
    if (!$urls) return ['total' => 0, 'checked' => 0, 'broken' => [], 'errors' => [], 'limit' => MIGRATION_IMAGE_LIMIT];

    $mh = curl_multi_init();
    $handles = [];
    foreach ($urls as $i => $url) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_NOBODY => false,
            CURLOPT_RANGE => '0-2047',
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_ENCODING => '',
            CURLOPT_CONNECTTIMEOUT => 4,
            CURLOPT_TIMEOUT => MIGRATION_IMAGE_TIMEOUT,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT => 'Mozilla/5.0 (compatible; WebfixerMigrationCheck/1.2)',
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
    foreach ($handles as [$ch, $url]) {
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

    return ['total' => count($urls), 'checked' => $checked, 'broken' => $broken, 'errors' => $errors, 'limit' => MIGRATION_IMAGE_LIMIT];
}

function migration_issue(string $level, string $title, string $detail = '', string $fix = ''): array
{
    return ['level' => $level, 'title' => $title, 'detail' => $detail, 'fix' => $fix];
}

/* ============================ 爬站相关 ============================ */

function migration_host_key(string $host): string
{
    return preg_replace('/^www\./i', '', strtolower($host));
}

function migration_normalize_domain(string $domain): string
{
    $domain = strtolower(trim($domain));
    $domain = preg_replace('#^https?://#i', '', $domain);
    $domain = preg_replace('#/.*$#', '', $domain);
    $domain = preg_replace('#:\d+$#', '', $domain);
    $domain = trim($domain, '.');
    if ($domain === '' || !preg_match('/^[a-z0-9\-]+(\.[a-z0-9\-]+)+$/', $domain)) return '';
    return $domain;
}

function migration_parse_old_domains(string $raw): array
{
    $raw = trim($raw);
    if ($raw === '') return [];
    $parts = preg_split('/[|;；\s,，]+/u', $raw);
    $out = [];
    foreach ($parts as $part) {
        $d = migration_normalize_domain((string)$part);
        if ($d === '') continue;
        $out[$d] = true;
        if (str_starts_with($d, 'www.')) {
            $out[substr($d, 4)] = true;
        } else {
            $out['www.' . $d] = true;
        }
    }
    return array_values(array_keys($out));
}

/** 统计 HTML 中旧域名出现次数，并提取可读的上下文样例（优先给出完整地址） */
function migration_scan_domains(string $html, array $domains, int $sampleLimit = 5): array
{
    $hits = 0;
    $samples = [];
    if (!$domains || $html === '') return ['hits' => 0, 'samples' => []];

    foreach ($domains as $domain) {
        $needle = preg_quote($domain, '/');
        $pattern = '/(?<![a-z0-9.\-])' . $needle . '(?![a-z0-9.\-])/i';
        if (!preg_match_all($pattern, $html, $m, PREG_OFFSET_CAPTURE)) continue;
        $hits += count($m[0]);

        foreach ($m[0] as $item) {
            if (count($samples) >= $sampleLimit) break 2;
            $offset = (int)$item[1];
            $window = substr($html, max(0, $offset - 220), 460);
            $window = mb_scrub($window, 'UTF-8');

            // 优先取出包含旧域名的属性值，这样样例直接是完整地址
            if (preg_match('/(?:href|src|action|poster|content|data-[a-z\-]+)\s*=\s*["\']([^"\']{0,300}' . $needle . '[^"\']{0,300})["\']/i', $window, $attr)) {
                $sample = trim(html_entity_decode($attr[1], ENT_QUOTES, 'UTF-8'));
            } elseif (preg_match('/(https?:\/\/[^\s"\'<>]*' . $needle . '[^\s"\'<>]*)/i', $window, $urlm)) {
                $sample = $urlm[1];
            } else {
                $sample = trim(preg_replace('/\s+/u', ' ', strip_tags($window)) ?? '');
            }
            if ($sample !== '') $samples[] = $sample;
        }
    }
    return ['hits' => $hits, 'samples' => array_slice(array_values(array_unique($samples)), 0, $sampleLimit)];
}

function migration_collect_links(string $html, string $baseUrl): array
{
    $links = [];
    $pattern = '/<a\b[^>]*\bhref=["\']([^"\']+)["\']/i';
    if (!preg_match_all($pattern, $html, $m)) return [];
    foreach ($m[1] as $raw) {
        $u = migration_resolve_url($baseUrl, $raw);
        if (!$u) continue;
        if (!preg_match('/^https?:\/\//i', $u)) continue;
        $u = preg_replace('/#.*$/', '', $u);
        if ($u === '' || $u === null) continue;
        $links[$u] = true;
    }
    return array_keys($links);
}

function migration_is_page_url(string $url): bool
{
    $path = parse_url($url, PHP_URL_PATH) ?: '/';
    $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
    if ($ext === '') return true;
    $skip = ['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'ico', 'bmp', 'pdf', 'zip', 'gz', 'rar', '7z',
        'mp4', 'mp3', 'avi', 'mov', 'wmv', 'flv', 'css', 'js', 'json', 'xml', 'txt', 'woff', 'woff2',
        'ttf', 'eot', 'otf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'exe', 'apk', 'dmg', 'map'];
    return !in_array($ext, $skip, true);
}

/** 并行抓取一批 URL（不跟随跳转，由调用方决定） */
function migration_fetch_many(array $urls, int $timeout = CRAWL_PAGE_TIMEOUT, int $maxBody = CRAWL_PAGE_BODY): array
{
    $results = [];
    if (!$urls) return $results;

    $mh = curl_multi_init();
    $handles = [];
    foreach ($urls as $url) {
        $state = new stdClass();
        $state->body = '';
        $state->headers = [];
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_ENCODING => '',
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT => 'Mozilla/5.0 (compatible; WebfixerMigrationCheck/1.2; +https://webtools.webfixer.cn/)',
            CURLOPT_HTTPHEADER => ['Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'],
            CURLOPT_WRITEFUNCTION => function ($ch, $chunk) use ($state, $maxBody) {
                if (strlen($state->body) >= $maxBody) return 0;
                $state->body .= $chunk;
                return strlen($chunk);
            },
            CURLOPT_HEADERFUNCTION => function ($ch, $line) use ($state) {
                $len = strlen($line);
                $parts = explode(':', $line, 2);
                if (count($parts) === 2) $state->headers[strtolower(trim($parts[0]))] = trim($parts[1]);
                return $len;
            },
        ]);
        curl_multi_add_handle($mh, $ch);
        $handles[] = [$ch, $url, $state];
    }

    do {
        $status = curl_multi_exec($mh, $running);
        if ($running) curl_multi_select($mh, 1.0);
    } while ($running && $status === CURLM_OK);

    foreach ($handles as [$ch, $url, $state]) {
        $info = curl_getinfo($ch);
        $results[$url] = [
            'url' => $url,
            'status' => (int)($info['http_code'] ?? 0),
            'body' => (string)$state->body,
            'headers' => $state->headers,
            'content_type' => (string)($info['content_type'] ?? ''),
            'error' => curl_error($ch),
            'errno' => curl_errno($ch),
            'elapsed_ms' => (int)round((float)($info['total_time'] ?? 0) * 1000),
        ];
        curl_multi_remove_handle($mh, $ch);
        curl_close($ch);
    }
    curl_multi_close($mh);

    return $results;
}

/** 读取站点的 sitemap，作为爬取种子 */
function migration_sitemap_seeds(string $root, string $siteHost, int $limit): array
{
    $candidates = ['/sitemap.xml', '/sitemap_index.xml', '/wp-sitemap.xml', '/sitemap.txt', '/sitemap'];
    $urls = [];
    foreach ($candidates as $path) $urls[] = $root . $path;

    $first = migration_fetch_many($urls, 6, 262144);
    $found = [];
    $seeds = [];

    foreach ($first as $url => $res) {
        if ($res['status'] < 200 || $res['status'] >= 300) continue;
        $body = $res['body'];
        if ($body === '') continue;

        if (stripos($body, '<sitemapindex') !== false) {
            $found[] = $url;
            preg_match_all('/<loc>\s*([^<\s]+)\s*<\/loc>/i', $body, $m);
            $subs = array_slice(array_values(array_unique($m[1])), 0, 5);
            $subRes = migration_fetch_many($subs, 6, 524288);
            foreach ($subRes as $sub) {
                if ($sub['status'] < 200 || $sub['status'] >= 300) continue;
                preg_match_all('/<loc>\s*([^<\s]+)\s*<\/loc>/i', $sub['body'], $mm);
                foreach ($mm[1] as $loc) {
                    $host = (string)parse_url($loc, PHP_URL_HOST);
                    if ($host !== '' && migration_host_key($host) === $siteHost) $seeds[$loc] = true;
                }
            }
        } elseif (stripos($body, '<urlset') !== false) {
            $found[] = $url;
            preg_match_all('/<loc>\s*([^<\s]+)\s*<\/loc>/i', $body, $m);
            foreach ($m[1] as $loc) {
                $host = (string)parse_url($loc, PHP_URL_HOST);
                if ($host !== '' && migration_host_key($host) === $siteHost) $seeds[$loc] = true;
            }
        } else {
            preg_match_all('/^https?:\/\/\S+$/mi', $body, $m);
            if (!empty($m[0])) {
                $found[] = $url;
                foreach ($m[0] as $loc) {
                    $host = (string)parse_url($loc, PHP_URL_HOST);
                    if ($host !== '' && migration_host_key($host) === $siteHost) $seeds[$loc] = true;
                }
            }
        }
        if (count($seeds) >= $limit) break;
    }

    return [
        'checked' => $urls,
        'found' => $found,
        'urls' => array_slice(array_keys($seeds), 0, $limit),
    ];
}

/**
 * 识别 CMS / 建站系统，并给出旧域名通常藏在哪里的提示。
 *
 * 只看「结构性证据」：generator 元标签、X-Powered-By 响应头、Cookie 名、
 * 页面 src/href 里的特征目录。不扫描正文文字，避免文章里提到
 * WordPress/Typecho 之类的词就误判。
 */
function migration_detect_cms(string $html, array $headers, string $url): array
{
    $generator = strtolower(migration_extract_meta($html, 'generator'));
    $powered = strtolower($headers['x-powered-by'] ?? '');
    $cookie = strtolower($headers['set-cookie'] ?? '');

    $attrBlob = '';
    if (preg_match_all('/(?:href|src|action|data-src)=["\']([^"\']+)["\']/i', $html, $m)) {
        $attrBlob = strtolower(implode(' ', array_slice(array_unique($m[1]), 0, 400)));
    }

    $rules = [
        ['WordPress', ['wordpress'], ['/wp-content/', '/wp-includes/', '/wp-json'], '', '旧域名常见位置：wp_options 表的 siteurl 与 home；wp_posts.post_content 正文；wp_postmeta；页面和小工具里的自定义 HTML；主题/插件里写死的绝对地址。先改后台「设置-常规」里的地址，再用 SQL 或 Better Search Replace 批量替换正文。'],
        ['DedeCMS 织梦', ['dedecms', 'dede'], ['/templets/', '/dede/', '/plus/'], '', '旧域名常见位置：dede_sysconfig 里的 cfg_basehost 等配置项；dede_archives、dede_addonarticle 正文；templets 模板文件里的绝对地址；data/cache 缓存。'],
        ['帝国CMS', ['empirecms', 'ecms'], ['/e/data/', '/e/extend/', '/e/public/'], '', '旧域名常见位置：phome_enewsclass、phome_ecms_news 等表正文；e/config 配置；e/data 缓存；模板组里的绝对地址。'],
        ['Discuz', ['discuz'], ['/forum.php', '/static/image/', '/template/'], 'pre_sid', '旧域名常见位置：pre_common_setting 里的 siteurl；pre_forum_post 帖子正文；data/cache 缓存；模板与插件里的绝对地址。'],
        ['Z-BlogPHP', ['z-blogphp', 'zblog'], ['/zb_system/', '/zb_users/'], '', '旧域名常见位置：zbp_config 表（站点地址相关项）；zbp_post 正文；主题模板。'],
        ['Typecho', ['typecho'], ['/usr/themes/', '/var/typecho/'], '', '旧域名常见位置：typecho_options 里的 siteUrl；typecho_contents 正文；主题文件里的绝对地址。'],
        ['Joomla', ['joomla'], ['/media/system/js/', '/components/com_'], '', '旧域名常见位置：configuration.php 里的 $live_site；#__menu、#__content 正文。'],
        ['Drupal', ['drupal'], ['/sites/default/files/', 'drupal-settings-json'], '', '旧域名常见位置：sites/default/settings.php；数据库里的字段正文与 cache 表；主题模板。'],
        ['Ghost', ['ghost'], ['/assets/built/', 'ghost/api'], '', '旧域名常见位置：posts 表的 html 与 mobiledoc 字段；settings 表。'],
        ['Modera CMS', ['modera'], ['/theme/assets/', '/theme/'], '', '旧域名常见位置：后台「系统设置」里的站点地址；文章正文；主题与插件模板里的绝对地址。'],
        ['Hugo / Hexo / 静态站', ['hugo', 'hexo', 'jekyll'], ['/assets/', '/public/'], '', '静态站没有数据库，旧域名一般直接写死在 HTML、JSON 和 sitemap 里，全局搜索后批量替换再重新生成即可。'],
        ['ThinkPHP', ['thinkphp'], ['/static/', '/runtime/'], 'think_var', '旧域名常见位置：config 目录下的配置文件；runtime 缓存；模板里的绝对地址；数据库里的站点地址字段。'],
        ['Next.js / React 前端', ['next.js', 'nuxt'], ['/_next/static/', '/_nuxt/'], '', '旧域名常见位置：构建产物里的绝对地址需要重新构建；env 配置里的站点地址；后端接口返回的数据。'],
    ];

    $best = null;
    foreach ($rules as $rule) {
        [$label, $genKeys, $attrKeys, $cookieKeys, $hintText] = $rule;
        $score = 0;
        $evidence = [];

        foreach ($genKeys as $k) {
            if ($generator !== '' && strpos($generator, $k) !== false) {
                $score += 5;
                $evidence[] = 'generator: ' . migration_extract_meta($html, 'generator');
                break;
            }
        }
        foreach ($attrKeys as $k) {
            if ($attrBlob !== '' && strpos($attrBlob, $k) !== false) {
                $score += 2;
                $evidence[] = '资源路径 ' . $k;
                break;
            }
        }
        foreach ($genKeys as $k) {
            if ($powered !== '' && strpos($powered, $k) !== false) {
                $score += 2;
                $evidence[] = 'X-Powered-By: ' . $headers['x-powered-by'];
                break;
            }
        }
        if ($cookieKeys !== '' && $cookie !== '' && strpos($cookie, $cookieKeys) !== false) {
            $score += 1;
            $evidence[] = 'Set-Cookie: ' . $cookieKeys;
        }

        if ($score > 0 && ($best === null || $score > $best['score'])) {
            $best = ['name' => $label, 'score' => $score, 'evidence' => $evidence, 'hint' => $hintText];
        }
    }

    if ($best === null || $best['score'] < 2) {
        $name = '未识别（自定义或静态站）';
        $hint = '通用做法：先在网站文件里全局搜索旧域名，再到数据库里搜索所有文本字段（phpMyAdmin 的「搜索」页或 SQL 的 REPLACE()）。';
        $evidence = [];
        if (!empty($headers['server'])) $evidence[] = 'Server: ' . $headers['server'];
    } else {
        $name = $best['name'];
        $hint = $best['hint'];
        $evidence = array_values(array_unique($best['evidence']));
    }

    return [
        'name' => $name,
        'evidence' => array_slice($evidence, 0, 4),
        'hint' => $hint,
        'generator' => migration_extract_meta($html, 'generator'),
        'server' => $headers['server'] ?? '',
        'powered_by' => $headers['x-powered-by'] ?? '',
    ];
}

/** 爬站主流程 */
function migration_crawl(string $homeUrl, string $homeHtml, array $opts, array $homeHeaders): array
{
    $start = microtime(true);
    $pagesLimit = (int)$opts['pages'];
    $depthLimit = (int)$opts['depth'];
    $domains = $opts['old'];

    $host = (string)parse_url($homeUrl, PHP_URL_HOST);
    $siteHost = migration_host_key($host);
    $scheme = (string)(parse_url($homeUrl, PHP_URL_SCHEME) ?: 'https');
    $port = parse_url($homeUrl, PHP_URL_PORT);
    $root = $scheme . '://' . $host . ($port ? ':' . $port : '');

    $pages = [];
    $broken = [];
    $redirects = [];
    $mixedAll = [];
    $oldPages = [];
    $oldTotal = 0;
    $seen = [];
    $queue = [];

    $normalize = function (string $u) {
        $u = preg_replace('/#.*$/', '', $u) ?? $u;
        return $u;
    };

    // 种子：首页
    $homeClean = $normalize($homeUrl);
    $seen[$homeClean] = true;

    // 种子：sitemap
    $sitemap = ['checked' => [], 'found' => [], 'urls' => []];
    if ($opts['sitemap']) {
        $sitemap = migration_sitemap_seeds($root, $siteHost, $pagesLimit * 2);
        foreach ($sitemap['urls'] as $u) {
            $u = $normalize($u);
            if (isset($seen[$u])) continue;
            if (!migration_is_page_url($u)) continue;
            $seen[$u] = true;
            $queue[] = ['url' => $u, 'depth' => 1];
        }
    }

    $processPage = function (string $url, int $depth, array $res, bool $isHome = false) use (
        &$pages, &$broken, &$redirects, &$mixedAll, &$oldPages, &$oldTotal, &$queue, &$seen,
        $domains, $depthLimit, $siteHost, $normalize, $pagesLimit, $homeHtml, $homeHeaders
    ) {
        $status = (int)$res['status'];
        $contentType = strtolower((string)($res['content_type'] ?? ''));

        if ($status >= 300 && $status < 400) {
            $location = $res['headers']['location'] ?? '';
            $redirects[] = ['url' => $url, 'status' => $status, 'location' => $location];
            if ($location !== '' && $depth < $depthLimit) {
                $target = migration_resolve_reference($url, $location);
                if ($target) {
                    $target = $normalize($target);
                    $th = (string)parse_url($target, PHP_URL_HOST);
                    if ($th !== '' && migration_host_key($th) === $siteHost && !isset($seen[$target]) && count($seen) < $pagesLimit * 3) {
                        $seen[$target] = true;
                        $queue[] = ['url' => $target, 'depth' => $depth + 1];
                    }
                }
            }
            return;
        }

        if ($status === 0 || $status >= 400) {
            $broken[] = ['url' => $url, 'status' => $status, 'error' => $res['error'] ?? ''];
            return;
        }

        $body = $isHome ? $homeHtml : (string)$res['body'];
        if ($body === '') return;
        if ($contentType !== '' && strpos($contentType, 'html') === false && strpos($contentType, 'xml') === false) return;

        $title = migration_extract_title($body);
        $hits = ['hits' => 0, 'samples' => []];
        if ($domains) {
            $hits = migration_scan_domains($body, $domains, 3);
        }
        if ($hits['hits'] > 0) {
            $oldTotal += $hits['hits'];
            $oldPages[] = ['url' => $url, 'hits' => $hits['hits'], 'samples' => $hits['samples']];
        }

        $mixed = migration_collect_mixed($body, $url);
        if ($mixed) {
            foreach ($mixed as $mu) $mixedAll[$mu] = true;
        }

        $pages[] = [
            'url' => $url,
            'depth' => $depth,
            'status' => $status,
            'title' => $title,
            'hits' => $hits['hits'],
        ];

        if ($depth >= $depthLimit) return;
        foreach (migration_collect_links($body, $url) as $link) {
            $lh = (string)parse_url($link, PHP_URL_HOST);
            if ($lh === '' || migration_host_key($lh) !== $siteHost) continue;
            if (!migration_is_page_url($link)) continue;
            $link = $normalize($link);
            if (isset($seen[$link])) continue;
            if (count($seen) >= $pagesLimit * 3) break;
            $seen[$link] = true;
            $queue[] = ['url' => $link, 'depth' => $depth + 1];
        }
    };

    // 首页已经抓过，直接处理
    $processPage($homeClean, 0, [
        'status' => 200, // 已在快速体检确认可用
        'content_type' => $homeHeaders['content-type'] ?? 'text/html',
        'headers' => $homeHeaders,
        'error' => '',
    ], true);

    $stopReason = 'done';
    $scannedUrls = [$homeClean => true];

    while ($queue && count($pages) < $pagesLimit) {
        if ((microtime(true) - $start) > CRAWL_TIME_BUDGET) {
            $stopReason = 'time';
            break;
        }
        $batch = [];
        while ($queue && count($batch) < CRAWL_CONCURRENCY) {
            $item = array_shift($queue);
            if (!isset($item['url'])) continue;
            if (isset($scannedUrls[$item['url']])) continue;
            $scannedUrls[$item['url']] = true;
            $batch[] = $item;
        }
        if (!$batch) break;

        $fetched = migration_fetch_many(array_column($batch, 'url'));
        foreach ($batch as $item) {
            if (count($pages) >= $pagesLimit) break;
            if (!isset($fetched[$item['url']])) continue;
            $processPage($item['url'], (int)$item['depth'], $fetched[$item['url']]);
        }
    }

    if (count($pages) >= $pagesLimit && $queue) $stopReason = 'limit';

    return [
        'enabled' => true,
        'pages_limit' => $pagesLimit,
        'depth_limit' => $depthLimit,
        'pages_scanned' => count($pages),
        'pages_discovered' => count($seen),
        'queue_left' => count($queue),
        'elapsed_ms' => (int)round((microtime(true) - $start) * 1000),
        'stopped_reason' => $stopReason,
        'sitemap' => [
            'checked' => $sitemap['checked'],
            'found' => $sitemap['found'],
            'count' => count($sitemap['urls']),
        ],
        'cms' => migration_detect_cms($homeHtml, $homeHeaders, $homeUrl),
        'old_domains' => [
            'searched' => $domains,
            'total_hits' => $oldTotal,
            'pages' => array_slice($oldPages, 0, 40),
            'pages_with_hits' => count($oldPages),
        ],
        'pages' => $pages,
        'broken' => array_slice($broken, 0, 40),
        'redirects' => array_slice($redirects, 0, 30),
        'mixed_content' => [
            'count' => count($mixedAll),
            'items' => array_slice(array_keys($mixedAll), 0, 30),
        ],
    ];
}

/* ============================ 入口 ============================ */

$input = migration_normalize_url($_GET['url'] ?? ($_GET['host'] ?? ''));
if (!$input) {
    migration_reply(400, ['success' => false, 'message' => '请输入正确的域名或完整网址，例如 https://example.com']);
}

$mode = strtolower(trim((string)($_GET['mode'] ?? 'quick')));
$crawlEnabled = in_array($mode, ['crawl', 'full', 'site'], true);

$pagesParam = (int)($_GET['pages'] ?? 0);
if ($pagesParam <= 0) $pagesParam = CRAWL_DEFAULT_PAGES;
$pagesParam = max(1, min(CRAWL_MAX_PAGES, $pagesParam));

$depthParam = (int)($_GET['depth'] ?? 0);
if ($depthParam <= 0) $depthParam = CRAWL_DEFAULT_DEPTH;
$depthParam = max(1, min(5, $depthParam));

$crawlOpts = [
    'pages' => $pagesParam,
    'depth' => $depthParam,
    'old' => migration_parse_old_domains((string)($_GET['old'] ?? ($_GET['old_domain'] ?? ''))),
    'sitemap' => (string)($_GET['sitemap'] ?? '1') !== '0',
];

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

$redirect = ['checked' => false, 'http_to_https' => null];
if ($input['scheme'] === 'http') {
    $httpsUrl = 'https://' . $input['host'] . ($input['port'] === 80 ? '' : ':' . $input['port']) . $input['path'] . $input['query'];
    $https = migration_curl($httpsUrl, ['timeout' => 10]);
    $redirect['checked'] = true;
    $redirect['http_to_https'] = [
        'status' => $https['status'],
        'final_url' => $https['url'],
        'redirect_count' => $https['redirect_count'],
        'ok' => $https['status'] >= 200 && $https['status'] < 400 && stripos($https['url'], 'https://') === 0,
    ];
    if (!$redirect['http_to_https']['ok']) {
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

$imageLimit = $crawlEnabled ? 10 : MIGRATION_IMAGE_LIMIT;
$images = ['total' => 0, 'checked' => 0, 'broken' => [], 'errors' => [], 'limit' => $imageLimit];
if ($html !== '') {
    $imgUrls = array_slice(migration_collect_images($html, $home['url']), 0, $imageLimit);
    $images = migration_check_images($imgUrls);
    if (!empty($images['broken'])) {
        $issues[] = migration_issue('fail', '发现 ' . count($images['broken']) . ' 张图片返回 4xx/5xx', '已检测 ' . $images['checked'] . ' 张，最多检测 ' . $imageLimit . ' 张。', '修复图片路径、上传缺失文件，或批量替换旧域名。');
    }
}
$checks['images'] = $images;

$mixed = [];
if ($html !== '' && $input['scheme'] === 'https') {
    $mixed = migration_collect_mixed($html, $home['url']);
    if ($mixed) {
        $issues[] = migration_issue('fail', '首页发现 ' . count($mixed) . ' 个 HTTP 混合内容资源', '包括图片、脚本、样式、iframe 等，最多列出 50 个。', '将资源地址改为 HTTPS 或使用协议相对地址 //，并检查数据库中的旧域名。');
    }
}
$checks['mixed_content'] = ['count' => count($mixed), 'items' => $mixed];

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

/* 爬站体检 */
$crawl = ['enabled' => false];
if ($crawlEnabled) {
    if ($html === '') {
        $crawl = ['enabled' => true, 'error' => '首页无内容，无法开始爬取'];
        $issues[] = migration_issue('fail', '无法开始爬取', '首页未返回可解析的 HTML。', '先修复首页访问问题，再做整站爬取。');
    } else {
        $crawl = migration_crawl($home['url'], $html, $crawlOpts, $home['headers']);

        $oldInfo = $crawl['old_domains'];
        if (!empty($oldInfo['searched'])) {
            if ($oldInfo['pages_with_hits'] > 0) {
                $issues[] = migration_issue(
                    'fail',
                    '仍引用旧域名的页面：' . $oldInfo['pages_with_hits'] . ' 个（共 ' . $oldInfo['total_hits'] . ' 处）',
                    '已爬取 ' . $crawl['pages_scanned'] . ' 页，样例见报告中的「旧域名残留」列表。',
                    '把页面里的旧域名替换成新域名；' . ($crawl['cms']['hint'] ?? '')
                );
            } else {
                $issues[] = migration_issue('pass', '爬取页面未发现旧域名', '已检查 ' . $crawl['pages_scanned'] . ' 页。', '如果站点很大，可提高页数或按栏目目录分别爬取。');
            }
        }

        if (!empty($crawl['broken'])) {
            $issues[] = migration_issue(
                'fail',
                '爬取发现 ' . count($crawl['broken']) . ' 个页面打不开',
                '状态码 4xx/5xx 或请求失败，最多列出 40 个。',
                '逐个检查这些地址：常见原因是伪静态规则缺失、旧链接未做 301、图片/附件没有跟着迁移。'
            );
        }

        if (!empty($crawl['redirects'])) {
            $issues[] = migration_issue(
                'warn',
                '爬取发现 ' . count($crawl['redirects']) . ' 个页面发生跳转',
                '跳转过多会拖慢收录，也容易暴露旧域名。',
                '把跳转链收敛为一跳 301，并确保最终地址是新域名。'
            );
        }

        if (($crawl['mixed_content']['count'] ?? 0) > 0) {
            $issues[] = migration_issue(
                'fail',
                '爬取页面中发现 ' . $crawl['mixed_content']['count'] . ' 个 HTTP 混合内容资源',
                '多为图片、脚本、样式表仍写着 http:// 的旧地址。',
                '统一改为 https:// 或协议相对地址 //。'
            );
        }

        if ($crawl['sitemap']['count'] === 0) {
            $issues[] = migration_issue(
                'warn',
                '未读取到 sitemap',
                '已尝试 /sitemap.xml、/sitemap_index.xml、/wp-sitemap.xml、/sitemap.txt。',
                '有 sitemap 可以覆盖更深的文章页；没有 sitemap 时，可分别用栏目目录作为起点多次爬取。'
            );
        }
    }
}
$checks['crawl'] = $crawl;

$failCount = count(array_filter($issues, fn($i) => $i['level'] === 'fail'));
$warnCount = count(array_filter($issues, fn($i) => $i['level'] === 'warn'));
$score = max(0, 100 - $failCount * 18 - $warnCount * 7);

migration_reply(200, [
    'success' => true,
    'version' => '1.2',
    'target' => $input,
    'mode' => $crawlEnabled ? 'crawl' : 'quick',
    'generated_at' => date('Y-m-d H:i:s'),
    'score' => $score,
    'summary' => [
        'fail' => $failCount,
        'warn' => $warnCount,
        'pass' => max(0, count($checks) - $failCount - $warnCount),
    ],
    'checks' => $checks,
    'issues' => $issues,
    'server_side_note' => '数据库里的旧域名替换、文件权限、PHP/服务器错误日志无法从公网检测；爬站模式只能看到对外输出的页面，站点后台/数据库里的隐藏引用需要用服务器自查脚本。',
]);
