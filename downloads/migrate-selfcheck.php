<?php
/**
 * 网站迁移服务器端自查脚本
 *
 * 用途：在目标网站服务器内部检查：
 * 1. 网站目录中是否仍残留旧域名；
 * 2. 常见目录/文件权限是否异常；
 * 3. PHP 版本、扩展、错误日志等基础环境；
 * 4. 可选连接数据库，统计文本字段中旧域名命中的表和记录数。
 *
 * 安全说明：
 * - 本脚本只读取文件和数据库元数据，不修改、不删除、不写入任何业务数据。
 * - 数据库密码不会输出到报告，也不会写入日志。
 * - 请务必设置 ACCESS_KEY，并在检查完成后立即删除本文件。
 * - 数据库检查需要在下方填写数据库配置，或通过环境变量传入。
 *
 * 使用方法：
 * 1. 将本文件上传到目标网站根目录，例如 /www/wwwroot/example.com/migrate-selfcheck.php
 * 2. 浏览器访问：
 *    https://example.com/migrate-selfcheck.php?key=你的密钥
 * 3. 也可以命令行运行：
 *    php migrate-selfcheck.php --key=你的密钥 --old-domain=old.example.com --new-domain=new.example.com
 * 4. 检查完成后删除本文件。
 */

error_reporting(E_ALL & ~E_DEPRECATED & ~E_NOTICE);
ini_set('display_errors', '0');

// ===================== 配置区 =====================
// 必须修改：访问密钥。建议使用 32 位以上随机字符串。
// 也可通过环境变量 MIGRATE_SELFCHECK_KEY 传入，避免把密钥写进文件。
define('ACCESS_KEY', getenv('MIGRATE_SELFCHECK_KEY') ?: 'CHANGE_ME_TO_A_RANDOM_KEY');

// 要检查的旧域名，可在命令行或 URL 参数中覆盖。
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

$cli = PHP_SAPI === 'cli';
$providedKey = $cli ? migrate_cli_arg('key', '') : migrate_request('key', '');
if (ACCESS_KEY === 'CHANGE_ME_TO_A_RANDOM_KEY') {
    if ($cli) {
        fwrite(STDERR, "请先设置 MIGRATE_SELFCHECK_KEY 环境变量，或修改脚本中的 ACCESS_KEY。\n");
        exit(403);
    }
    http_response_code(403);
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><meta charset="utf-8"><title>未配置访问密钥</title><div style="padding:40px;font-family:sans-serif">请先设置访问密钥后再运行自查脚本。</div>';
    exit;
}
if (!hash_equals(ACCESS_KEY, (string)$providedKey)) {
    if ($cli) {
        fwrite(STDERR, "访问密钥错误。请使用 --key=你的密钥\n");
        exit(403);
    }
    http_response_code(403);
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><meta charset="utf-8"><title>禁止访问</title><div style="padding:40px;font-family:sans-serif">403：访问密钥错误。</div>';
    exit;
}

$oldDomain = migrate_normalize_domain((string)($cli ? migrate_cli_arg('old-domain', DEFAULT_OLD_DOMAIN) : migrate_request('old-domain', DEFAULT_OLD_DOMAIN)));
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

function migrate_scan_files(string $root, string $oldDomain): array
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
        if (array_intersect($parts, $GLOBALS['SKIP_DIRS'])) continue;

        $ext = strtolower($file->getExtension());
        if (in_array($ext, $GLOBALS['SKIP_EXTENSIONS'], true)) continue;
        if ($file->getSize() > $GLOBALS['MAX_FILE_SIZE']) continue;

        $content = @file_get_contents($path);
        if ($content === false) continue;

        $patterns = [
            '/https?:\/\/' . preg_quote($oldDomain, '/') . '/i',
            '/(?:^|[^a-z0-9.\-])' . preg_quote($oldDomain, '/') . '(?:[^a-z0-9.\-]|$)/i',
        ];
        $count = 0;
        foreach ($patterns as $pattern) {
            $count += preg_match_all($pattern, $content);
        }
        if ($count > 0) {
            $hits[] = [
                'path' => $relative,
                'matches' => $count,
                'size' => $file->getSize(),
                'mtime' => date('Y-m-d H:i:s', $file->getMTime()),
            ];
            $totalMatches += $count;
        }
    }

    return [$hits, $totalMatches];
}

if ($oldDomain !== '') {
    [$report['file_hits'], $report['summary']['total_matches']] = migrate_scan_files(SCAN_ROOT, $oldDomain);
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
    $owner = posix_getpwuid(fileowner($dir))['name'] ?? fileowner($dir);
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

if ($dbHost && $dbName && $dbUser && $oldDomain !== '') {
    try {
        $pdo = new PDO(
            "mysql:host={$dbHost};port={$dbPort};dbname={$dbName};charset=utf8mb4",
            $dbUser,
            $dbPass,
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_TIMEOUT => 8]
        );
        $report['database']['enabled'] = true;

        $tables = $pdo->query("SHOW TABLES")->fetchAll(PDO::FETCH_COLUMN);
        $needle = '%' . $oldDomain . '%';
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

            $where = implode(' OR ', array_map(fn($c) => "`{$c}` LIKE ?", $textColumns));
            $params = array_fill(0, count($textColumns), $needle);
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
