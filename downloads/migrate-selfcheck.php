<?php
/**
 * 网站迁移服务器端自查脚本
 *
 * 用途：在目标网站服务器内部检查：
 * 1. 网站目录中是否仍残留旧域名（支持同时查多个旧域名）；
 * 2. 常见目录/文件权限是否异常；
 * 3. PHP 版本、扩展、错误日志等基础环境；
 * 4. 可选连接数据库，统计文本字段中旧域名命中的表和记录数。
 *
 * 安全说明：
 * - 本脚本只读取文件和数据库元数据，不修改、不删除、不写入任何业务数据。
 * - 数据库密码不会输出到报告，也不会写入日志。
 * - 检查完成后请立即删除本文件。
 * - 数据库检查需要在下方填写数据库配置，或通过环境变量传入。
 *
 * 使用方法：
 * 1. 将本文件上传到目标网站根目录，例如 /www/wwwroot/example.com/migrate-selfcheck.php
 * 2. 上传后立刻在浏览器打开一次：
 *    https://example.com/migrate-selfcheck.php?init=1
 *    脚本会自动生成随机访问密钥（写入同目录 migrate-selfcheck.key.php）并直接打开报告，
 *    不需要手改脚本里的任何内容。这一步只有第一次有效。
 * 3. 之后的访问地址（可收藏/复制给别人看）：
 *    https://example.com/migrate-selfcheck.php?key=生成的密钥&old-domain=old.example.com|www.old.example.com&new-domain=new.example.com
 * 4. 也可以命令行运行（命令行不需要密钥）：
 *    php migrate-selfcheck.php --old-domain=old.example.com --new-domain=new.example.com
 * 5. 检查完成后删除本文件和 migrate-selfcheck.key.php。
 */

error_reporting(E_ALL & ~E_DEPRECATED & ~E_NOTICE);
ini_set('display_errors', '0');

// ===================== 配置区 =====================
// 访问密钥，可以留空。
// 留空时：第一次打开脚本会自动生成一个 32 位随机密钥，写入同目录的
//         migrate-selfcheck.key.php，然后直接跳到带 key 的地址，不用手改文件。
// 想自己指定：把随机串填进下面的引号里即可。
// 也可以用环境变量 MIGRATE_SELFCHECK_KEY 覆盖。
// 命令行运行（php migrate-selfcheck.php）不需要密钥。
$ACCESS_KEY = '';

// 要检查的旧域名。多个用竖线 | 分隔，例如：old.example.com|www.old.example.com
// 也可以在 URL 参数 old-domain 或命令行 --old-domain= 里覆盖。
const DEFAULT_OLD_DOMAIN = 'old.example.com';

// 新域名，仅用于报告展示和可选对比。
const DEFAULT_NEW_DOMAIN = 'new.example.com';

// 扫描网站根目录。默认使用本文件所在目录。
const SCAN_ROOT = __DIR__;

// 扫描时跳过的目录/文件。
const SKIP_DIRS = [
    '.git', '.svn', 'node_modules', 'vendor', 'runtime', 'cache',
    'uploads', 'upload', 'backup', 'backups', 'log', 'logs',
];
const SKIP_EXTENSIONS = ['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'ico', 'zip', 'gz', 'tar', 'rar', '7z', 'mp4', 'mp3', 'pdf', 'woff', 'woff2', 'ttf', 'eot'];

// 单个文件最大扫描大小，避免读取超大文件。
const MAX_FILE_SIZE = 5 * 1024 * 1024;

// 数据库配置：建议优先使用环境变量，不要把密码写进文件。
// 环境变量：MIGRATE_DB_HOST、MIGRATE_DB_PORT、MIGRATE_DB_NAME、MIGRATE_DB_USER、MIGRATE_DB_PASS、MIGRATE_DB_PREFIX
const DB_HOST = '';
const DB_PORT = 3306;
const DB_NAME = '';
const DB_USER = '';
const DB_PASS = '';
const DB_PREFIX = '';
// ==================================================

function migrate_cli_arg(string $name, $default = '')
{
    global $argv;
    if (PHP_SAPI !== 'cli') return $default;
    foreach ($argv as $arg) {
        if (strpos($arg, '--' . $name . '=') === 0) {
            return substr($arg, strlen('--' . $name . '='));
        }
        if ($arg === '--' . $name) return true;
    }
    return $default;
}

function migrate_request(string $name, $default = '')
{
    return $_GET[$name] ?? $default;
}

function migrate_h($value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

function migrate_json($data, int $code = 200): void
{
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
    exit;
}

function migrate_human_size(int $bytes): string
{
    $units = ['B', 'KB', 'MB', 'GB'];
    $i = 0;
    while ($bytes >= 1024 && $i < count($units) - 1) {
        $bytes /= 1024;
        $i++;
    }
    return round($bytes, 2) . ' ' . $units[$i];
}

function migrate_normalize_domain(string $domain): string
{
    $domain = trim($domain);
    $domain = preg_replace('#^https?://#i', '', $domain);
    $domain = rtrim($domain, '/');
    $domain = preg_replace('#/.*$#', '', $domain);
    return strtolower($domain);
}

/** 解析旧域名列表：支持竖线 |、分号 ; ；、空格、换行分隔；自动补 www. 变体 */
function migrate_parse_domains(string $raw): array
{
    $raw = trim($raw);
    if ($raw === '') return [];
    $parts = preg_split('/[|;；,\s]+/u', $raw);
    $out = [];
    foreach ($parts as $part) {
        $d = migrate_normalize_domain((string)$part);
        if ($d === '' || strpos($d, '.') === false) continue;
        $out[$d] = true;
        $out[str_starts_with($d, 'www.') ? substr($d, 4) : 'www.' . $d] = true;
    }
    return array_values(array_keys($out));
}

$cli = PHP_SAPI === 'cli';
$providedKey = $cli ? migrate_cli_arg('key', '') : migrate_request('key', '');

// 密钥来源优先级：环境变量 > 脚本里填的 $ACCESS_KEY > 自动生成的密钥文件
$keyFile = __DIR__ . DIRECTORY_SEPARATOR . 'migrate-selfcheck.key.php';
$envKey = trim((string)getenv('MIGRATE_SELFCHECK_KEY'));
if ($ACCESS_KEY === '' && $envKey !== '') $ACCESS_KEY = $envKey;
if ($ACCESS_KEY === '' && is_file($keyFile)) {
    $savedKey = @include $keyFile;
    if (is_string($savedKey) && trim($savedKey) !== '') $ACCESS_KEY = trim($savedKey);
}

if (!$cli) {
    if ($ACCESS_KEY === '') {
        // 第一次访问：生成随机密钥并写文件，然后跳到带 key 的地址
        if ((string)($_GET['init'] ?? '') === '1') {
            $newKey = bin2hex(random_bytes(16));
            $keyPhp = "<?php\n// 由 migrate-selfcheck.php 自动生成；删除本文件后重新访问 ?init=1 可重新生成。\nreturn '" . $newKey . "';\n";
            if (@file_put_contents($keyFile, $keyPhp, LOCK_EX) === false) {
                http_response_code(500);
                header('Content-Type: text/html; charset=utf-8');
                echo '<!doctype html><meta charset="utf-8"><div style="padding:40px;font-family:sans-serif;line-height:1.8">'
                    . '<h2>写入密钥文件失败</h2><p>脚本所在目录不可写。请手动把密钥填进脚本配置区的 $ACCESS_KEY，或给目录写权限后重试。</p></div>';
                exit;
            }
            @chmod($keyFile, 0600);
            $ACCESS_KEY = $newKey;
            $params = $_GET;
            unset($params['init']);
            $params['key'] = $newKey;
            $basePath = strtok((string)($_SERVER['REQUEST_URI'] ?? '/'), '?');
            header('Location: ' . $basePath . '?' . http_build_query($params));
            exit;
        }

        http_response_code(403);
        header('Content-Type: text/html; charset=utf-8');
        echo '<!doctype html><meta charset="utf-8"><title>未初始化</title><div style="padding:40px;font-family:sans-serif;line-height:1.9;max-width:760px">'
            . '<h2 style="margin:0 0 12px">自查脚本还没初始化密钥</h2>'
            . '<p>打开下面这个地址即可完成初始化：会自动生成随机密钥，并直接跳到体检报告。这一步只有第一次有效，之后再用带 key 的链接访问。</p>'
            . '<p><a href="?init=1">' . htmlspecialchars(strtok((string)($_SERVER['REQUEST_URI'] ?? '/'), '?'), ENT_QUOTES) . '?init=1</a></p>'
            . '<p style="color:#6b7280;font-size:14px">安全提示：脚本上传到网站后请立刻打开一次完成初始化，避免被别人抢先。如果已经被别人抢先，删除同目录的 migrate-selfcheck.key.php，再访问 <code>?init=1</code> 重新生成即可。</p>'
            . '</div>';
        exit;
    }

    if (!hash_equals($ACCESS_KEY, (string)$providedKey)) {
        http_response_code(403);
        header('Content-Type: text/html; charset=utf-8');
        echo '<!doctype html><meta charset="utf-8"><title>禁止访问</title><div style="padding:40px;font-family:sans-serif;line-height:1.8">'
            . '403：访问密钥错误。<br><span style="color:#6b7280">密钥在脚本配置区的 $ACCESS_KEY，或同目录 migrate-selfcheck.key.php 里；忘记的话直接访问 <code>?init=1</code> 重新生成。</span></div>';
        exit;
    }
}

$oldDomainRaw = (string)($cli ? migrate_cli_arg('old-domain', DEFAULT_OLD_DOMAIN) : migrate_request('old-domain', DEFAULT_OLD_DOMAIN));
$oldDomains = migrate_parse_domains($oldDomainRaw);
$oldDomain = implode(', ', $oldDomains);
$newDomain = migrate_normalize_domain((string)($cli ? migrate_cli_arg('new-domain', DEFAULT_NEW_DOMAIN) : migrate_request('new-domain', DEFAULT_NEW_DOMAIN)));
$format = $cli ? 'text' : (migrate_request('format', 'html') === 'json' ? 'json' : 'html');

$report = [
    'generated_at' => date('Y-m-d H:i:s'),
    'php_version' => PHP_VERSION,
    'server_software' => $_SERVER['SERVER_SOFTWARE'] ?? 'CLI',
    'document_root' => $_SERVER['DOCUMENT_ROOT'] ?? SCAN_ROOT,
    'scan_root' => SCAN_ROOT,
    'old_domain' => $oldDomain,
    'new_domain' => $newDomain,
    'file_hits' => [],
    'permission_issues' => [],
    'environment' => [],
    'database' => ['enabled' => false, 'error' => '', 'tables' => []],
    'summary' => ['files_with_old_domain' => 0, 'total_matches' => 0, 'permission_issues' => 0, 'db_tables' => 0, 'db_rows' => 0],
];

$requiredExtensions = ['pdo', 'pdo_mysql', 'openssl', 'curl', 'mbstring'];
foreach ($requiredExtensions as $ext) {
    $report['environment'][$ext] = extension_loaded($ext) ? '已启用' : '未启用';
}
$report['environment']['memory_limit'] = ini_get('memory_limit');
$report['environment']['max_execution_time'] = ini_get('max_execution_time');
$report['environment']['disable_functions'] = ini_get('disable_functions');

function migrate_scan_files(string $root, array $oldDomains): array
{
    $hits = [];
    $totalMatches = 0;
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::SELF_FIRST
    );

    foreach ($iterator as $file) {
        if (!$file->isFile()) continue;
        $path = $file->getPathname();
        $relative = ltrim(str_replace($root, '', $path), DIRECTORY_SEPARATOR);
        $parts = explode(DIRECTORY_SEPARATOR, $relative);
        if (array_intersect($parts, SKIP_DIRS)) continue;
        // 跳过脚本自己和自动生成的密钥文件，避免自己命中自己
        if ($relative === basename(__FILE__) || $relative === 'migrate-selfcheck.key.php') continue;

        $ext = strtolower($file->getExtension());
        if (in_array($ext, SKIP_EXTENSIONS, true)) continue;
        if ($file->getSize() > MAX_FILE_SIZE) continue;

        $content = @file_get_contents($path);
        if ($content === false) continue;

        $count = 0;
        $matched = [];
        foreach ($oldDomains as $oldDomain) {
            // 一次正则即可匹配 http://old 和裸域名两种写法，避免重复计数
            $pattern = '/(?<![a-z0-9.\-])' . preg_quote($oldDomain, '/') . '(?![a-z0-9.\-])/i';
            $n = preg_match_all($pattern, $content);
            if ($n > 0) {
                $count += $n;
                $matched[$oldDomain] = $n;
            }
        }
        if ($count > 0) {
            $hits[] = [
                'path' => $relative,
                'matches' => $count,
                'domains' => $matched,
                'size' => $file->getSize(),
                'mtime' => date('Y-m-d H:i:s', $file->getMTime()),
            ];
            $totalMatches += $count;
        }
    }

    return [$hits, $totalMatches];
}

if ($oldDomains) {
    [$report['file_hits'], $report['summary']['total_matches']] = migrate_scan_files(SCAN_ROOT, $oldDomains);
    $report['summary']['files_with_old_domain'] = count($report['file_hits']);
}

$watchDirs = [
    SCAN_ROOT,
    SCAN_ROOT . '/runtime',
    SCAN_ROOT . '/cache',
    SCAN_ROOT . '/uploads',
    SCAN_ROOT . '/upload',
    SCAN_ROOT . '/public',
    SCAN_ROOT . '/assets',
];
foreach ($watchDirs as $dir) {
    if (!file_exists($dir)) continue;
    $perms = substr(sprintf('%o', fileperms($dir)), -4);
    $writable = is_writable($dir);
    $ownerId = @fileowner($dir);
    if (function_exists('posix_getpwuid')) {
        $pw = @posix_getpwuid($ownerId);
        $owner = is_array($pw) && isset($pw['name']) ? $pw['name'] : (string)$ownerId;
    } else {
        $owner = (string)$ownerId;
    }
    if (!$writable) {
        $report['permission_issues'][] = [
            'path' => str_replace(SCAN_ROOT, '.', $dir),
            'permissions' => $perms,
            'owner' => $owner,
            'issue' => '目录不可写；如果程序需要写入缓存、上传或日志，可能导致失败。',
        ];
    }
}

$dbHost = getenv('MIGRATE_DB_HOST') ?: DB_HOST;
$dbPort = (int)(getenv('MIGRATE_DB_PORT') ?: DB_PORT);
$dbName = getenv('MIGRATE_DB_NAME') ?: DB_NAME;
$dbUser = getenv('MIGRATE_DB_USER') ?: DB_USER;
$dbPass = getenv('MIGRATE_DB_PASS') ?: DB_PASS;
$dbPrefix = getenv('MIGRATE_DB_PREFIX') ?: DB_PREFIX;

if ($dbHost && $dbName && $dbUser && $oldDomains) {
    try {
        $pdo = new PDO(
            "mysql:host={$dbHost};port={$dbPort};dbname={$dbName};charset=utf8mb4",
            $dbUser,
            $dbPass,
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_TIMEOUT => 8]
        );
        $report['database']['enabled'] = true;

        $tables = $pdo->query("SHOW TABLES")->fetchAll(PDO::FETCH_COLUMN);
        $needles = array_map(fn($d) => '%' . $d . '%', $oldDomains);
        foreach ($tables as $table) {
            if ($dbPrefix && strpos($table, $dbPrefix) !== 0) continue;
            $columns = $pdo->query("SHOW COLUMNS FROM `{$table}`")->fetchAll(PDO::FETCH_ASSOC);
            $textColumns = [];
            foreach ($columns as $col) {
                $type = strtolower($col['Type']);
                if (preg_match('/(char|varchar|text|mediumtext|longtext|json)/', $type)) {
                    $textColumns[] = $col['Field'];
                }
            }
            if (!$textColumns) continue;

            $conds = [];
            $params = [];
            foreach ($textColumns as $col) {
                foreach ($needles as $needle) {
                    $conds[] = "`{$col}` LIKE ?";
                    $params[] = $needle;
                }
            }
            $where = implode(' OR ', $conds);
            $stmt = $pdo->prepare("SELECT COUNT(*) FROM `{$table}` WHERE {$where}");
            $stmt->execute($params);
            $count = (int)$stmt->fetchColumn();
            if ($count > 0) {
                $report['database']['tables'][] = [
                    'table' => $table,
                    'columns' => $textColumns,
                    'rows_with_old_domain' => $count,
                ];
                $report['summary']['db_tables']++;
                $report['summary']['db_rows'] += $count;
            }
        }
    } catch (Throwable $e) {
        $report['database']['error'] = $e->getMessage();
    }
} else {
    $report['database']['error'] = '未配置数据库，或未提供旧域名；可只做文件与权限检查。';
}

if ($format === 'json') {
    migrate_json($report);
}

if ($cli) {
    echo "网站迁移自查报告\n";
    echo "生成时间：{$report['generated_at']}\n";
    echo "旧域名：{$oldDomain}\n";
    echo "新域名：{$newDomain}\n";
    echo "文件命中：{$report['summary']['files_with_old_domain']} 个文件，共 {$report['summary']['total_matches']} 处\n";
    foreach ($report['file_hits'] as $hit) {
        echo "  - {$hit['path']}：{$hit['matches']} 处\n";
    }
    echo "权限问题：{$report['summary']['permission_issues']} 个\n";
    foreach ($report['permission_issues'] as $item) {
        echo "  - {$item['path']} [{$item['permissions']}] {$item['issue']}\n";
    }
    echo "数据库：";
    if ($report['database']['enabled']) {
        echo "{$report['summary']['db_tables']} 张表，约 {$report['summary']['db_rows']} 行命中\n";
        foreach ($report['database']['tables'] as $t) {
            echo "  - {$t['table']}：{$t['rows_with_old_domain']} 行\n";
        }
    } else {
        echo $report['database']['error'] . "\n";
    }
    exit(0);
}

header('Content-Type: text/html; charset=utf-8');
?>
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>网站迁移服务器自查报告</title>
<style>
body{margin:0;background:#f5f7fb;color:#1f2937;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif;line-height:1.6}
.wrap{max-width:980px;margin:0 auto;padding:32px 18px}
.card{background:#fff;border:1px solid #e5e7eb;border-radius:14px;padding:22px;margin:16px 0;box-shadow:0 8px 24px rgba(15,23,42,.05)}
h1{font-size:26px;margin:0 0 8px}h2{font-size:18px;margin:0 0 14px}
.muted{color:#6b7280}.ok{color:#047857}.warn{color:#b45309}.bad{color:#b91c1c}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{border-bottom:1px solid #e5e7eb;padding:10px 8px;text-align:left;vertical-align:top}
th{background:#f9fafb}.tag{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600}
.tag.bad{background:#fee2e2}.tag.warn{background:#fef3c7}.tag.ok{background:#d1fae5}
pre{background:#0f172a;color:#e5e7eb;padding:14px;border-radius:10px;overflow:auto;font-size:12px}
.btn{display:inline-block;background:#2563eb;color:#fff;text-decoration:none;padding:9px 15px;border-radius:9px;margin-right:8px}
</style>
</head>
<body><div class="wrap">
<h1>网站迁移服务器自查报告</h1>
<div class="muted">生成时间：<?=migrate_h($report['generated_at'])?>　旧域名：<?=migrate_h($oldDomain)?>　新域名：<?=migrate_h($newDomain)?></div>

<div class="card">
<h2>汇总</h2>
<table>
<tr><th>旧域名文件命中</th><td><?= (int)$report['summary']['files_with_old_domain'] ?> 个文件 / <?= (int)$report['summary']['total_matches'] ?> 处</td></tr>
<tr><th>权限问题</th><td><?= (int)$report['summary']['permission_issues'] ?> 个</td></tr>
<tr><th>数据库命中</th><td><?= $report['database']['enabled'] ? (int)$report['summary']['db_tables'].' 张表 / 约 '.(int)$report['summary']['db_rows'].' 行' : migrate_h($report['database']['error']) ?></td></tr>
</table>
<p class="muted">本脚本只读取和统计，不会修改文件或数据库。检查完成后请立即删除本文件。</p>
<a class="btn" href="?key=<?=urlencode($providedKey)?>&format=json&old-domain=<?=urlencode($oldDomain)?>&new-domain=<?=urlencode($newDomain)?>">导出 JSON</a>
</div>

<div class="card">
<h2>文件中的旧域名</h2>
<?php if (!$report['file_hits']): ?><p class="ok">未在扫描目录中发现旧域名。</p><?php else: ?>
<table><thead><tr><th>文件</th><th>命中次数</th><th>大小</th><th>修改时间</th></tr></thead><tbody>
<?php foreach ($report['file_hits'] as $hit): ?>
<tr><td><code><?=migrate_h($hit['path'])?></code></td><td class="bad"><?= (int)$hit['matches'] ?></td><td><?=migrate_h(migrate_human_size($hit['size']))?></td><td><?=migrate_h($hit['mtime'])?></td></tr>
<?php endforeach; ?></tbody></table>
<?php endif; ?>
</div>

<div class="card">
<h2>目录权限</h2>
<?php if (!$report['permission_issues']): ?><p class="ok">未发现明显不可写的常见目录。</p><?php else: ?>
<table><thead><tr><th>目录</th><th>权限</th><th>属主</th><th>问题</th></tr></thead><tbody>
<?php foreach ($report['permission_issues'] as $item): ?>
<tr><td><code><?=migrate_h($item['path'])?></code></td><td><?=migrate_h($item['permissions'])?></td><td><?=migrate_h($item['owner'])?></td><td class="warn"><?=migrate_h($item['issue'])?></td></tr>
<?php endforeach; ?></tbody></table>
<?php endif; ?>
</div>

<div class="card">
<h2>数据库检查</h2>
<?php if (!$report['database']['enabled']): ?>
<p class="muted"><?=migrate_h($report['database']['error'])?></p>
<p>如需检查数据库，请在脚本配置区填写数据库信息，或使用环境变量传入；也可以使用命令行参数。</p>
<?php else: ?>
<?php if (!$report['database']['tables']): ?><p class="ok">未发现文本字段包含旧域名的表。</p><?php else: ?>
<table><thead><tr><th>表名</th><th>命中行数</th><th>检查字段</th></tr></thead><tbody>
<?php foreach ($report['database']['tables'] as $table): ?>
<tr><td><code><?=migrate_h($table['table'])?></code></td><td class="bad"><?= (int)$table['rows_with_old_domain'] ?></td><td><?=migrate_h(implode(', ', $table['columns']))?></td></tr>
<?php endforeach; ?></tbody></table>
<?php endif; ?>
<?php endif; ?>
</div>

<div class="card">
<h2>运行环境</h2>
<table>
<?php foreach ($report['environment'] as $k => $v): ?>
<tr><th><?=migrate_h($k)?></th><td><?=migrate_h(is_bool($v) ? ($v ? '是' : '否') : $v)?></td></tr>
<?php endforeach; ?>
</table>
</div>
</div></body></html>
