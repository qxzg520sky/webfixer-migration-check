# WebFixer 网站迁移体检工具

网站换域名、换服务器、或者搬家完成后，用它快速体检。分两部分：

1. **在线体检接口 `migration-check.php`**：由网站服务器发起检测，支持两种模式——
   - 快速模式：只查首页的 DNS、HTTPS、跳转、标题、图片 404、混合内容、安全响应头；
   - **爬站模式（v1.2 新增）**：从首页开始爬取站内链接（自动读取 sitemap），逐页检查旧域名残留、404/500 页面、页面跳转、混合内容，并识别 CMS 类型。
2. **服务器端自查脚本 `downloads/migrate-selfcheck.php`**：由站长上传到目标网站目录，检查文件里的旧域名残留、目录权限，可选连数据库统计命中行数。

## 在线体检能检查什么

**两种模式都查（首页层面）**

- DNS A / AAAA / CNAME 解析
- HTTPS 证书、有效期、签发机构和证书域名
- HTTP 到 HTTPS、旧域名到新域名的跳转链
- 首页状态码、响应时间、页面标题和描述
- 首页图片资源的 404 / 非 200 状态
- 页面中的 HTTP 混合内容
- 常见安全响应头
- 汇总评分、问题数量和修复建议

**只有爬站模式查（整站层面）**

- 逐个页面搜索旧域名残留（`http://旧域名`、裸域名、`https://旧域名` 都能命中），并给出命中的完整地址样例
- 站内页面返回 4xx/5xx 的清单
- 页面跳转链（旧链接没做 301、跳转过多）
- 各页面里的 HTTP 混合内容
- CMS 类型识别 + 对应的「旧域名一般藏在哪」提示（WordPress、织梦、帝国、Discuz、Z-Blog、Typecho、Joomla、Drupal、Ghost、Modera、ThinkPHP、静态站、Next.js）

## 部署在线接口

把 `migration-check.php` 上传到工具箱可访问目录，例如：

```text
/www/wwwroot/webtools/migration-check.php
```

快速模式：

```bash
curl 'https://webtools.webfixer.cn/migration-check.php?url=example.com'
```

爬站模式（最多 20 页，查旧域名残留）：

```bash
curl 'https://webtools.webfixer.cn/migration-check.php?url=example.com&mode=crawl&pages=20&old=old.example.com|www.old.example.com'
```

### 参数说明

| 参数 | 说明 |
| --- | --- |
| `url` | 必填，新域名或完整网址 |
| `mode` | `quick`（默认，只查首页）/ `crawl`（爬站） |
| `pages` | 爬站页数上限，默认 20，最大 80 |
| `depth` | 爬取深度，默认 3，最大 5 |
| `old` | 旧域名，多个用竖线 `\|` 分隔，会自动补 `www.` 变体 |
| `sitemap` | 默认 `1`，读取 `/sitemap.xml`、`/sitemap_index.xml`、`/wp-sitemap.xml`、`/sitemap.txt` 作为爬取种子；传 `0` 关闭 |

建议服务器已启用：PHP cURL、OpenSSL、mbstring、JSON。接口只允许探测公网域名，内网、保留地址、本地地址一律拒绝；爬取范围限制在目标站点同一主机内。

## 服务器端自查（v1.2 起不用改代码）

### 1. 上传

下载 `downloads/migrate-selfcheck.php`，上传到目标网站根目录：

```text
/www/wwwroot/example.com/migrate-selfcheck.php
```

### 2. 打开一次完成初始化

```text
https://example.com/migrate-selfcheck.php?init=1
```

脚本会**自动生成 32 位随机密钥**，写入同目录 `migrate-selfcheck.key.php`，然后直接跳到带 key 的报告页。不需要手工改 `$ACCESS_KEY`。

- 这一步只有第一次有效，所以上传后请立刻打开，避免被别人抢先；
- 如果已经被抢先，删除 `migrate-selfcheck.key.php` 再访问 `?init=1` 重新生成；
- 想自己指定密钥：把随机串填进脚本配置区的 `$ACCESS_KEY`，或用环境变量 `MIGRATE_SELFCHECK_KEY`。

### 3. 查多个旧域名

```text
https://example.com/migrate-selfcheck.php?key=生成的密钥&old-domain=old.example.com|www.old.example.com&new-domain=new.example.com
```

### 4. 数据库检查（可选）

数据库配置同样可以直接写在脚本里，或者用环境变量：

```text
MIGRATE_DB_HOST
MIGRATE_DB_PORT
MIGRATE_DB_NAME
MIGRATE_DB_USER
MIGRATE_DB_PASS
MIGRATE_DB_PREFIX
```

命令行运行不需要密钥：

```bash
php migrate-selfcheck.php --old-domain=old.example.com --new-domain=new.example.com
```

脚本只读取文件、权限和数据库元数据，不修改、不删除、不写入任何业务数据，也不会输出数据库密码。

### 5. 检查完成后删除

删掉 `migrate-selfcheck.php` 和 `migrate-selfcheck.key.php`，避免被他人重复访问。

## 局限说明

- 爬站模式只认页面 HTML 里能看到的链接。纯 JavaScript 渲染的站点（前端请求接口出列表）爬不到深层页面，这种情况请把栏目页或 sitemap 地址作为起点多次爬取。
- 后台、数据库、配置文件里的旧域名对外不可见，只能靠服务器自查脚本。
- 单次请求有时间预算（约 22 秒），站点很大时请分栏目爬取。

## 安全说明

- 服务器端脚本必须能生成和使用强随机密钥；不要把密钥、数据库密码写进公开仓库。
- 不要把脚本长期保留在网站根目录。
- 数据库检查只统计命中行数、表名和字段名，不导出业务数据。
- 在线接口会拒绝内网、保留地址和本地地址，避免被用于内网探测。

## 许可证

MIT License
