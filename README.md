# WebFixer 网站迁移体检工具

用于网站换域名、换服务器或迁移完成后的快速体检。工具分为两部分：

1. **在线体检接口 `migration-check.php`**：由网站服务器发起 DNS、HTTPS、跳转、页面标题、图片资源、混合内容和安全响应头等检测。
2. **服务器端自查脚本 `downloads/migrate-selfcheck.php`**：由站长上传到目标网站目录，检查文件中的旧域名残留、目录权限和可选数据库命中情况。

## 在线体检能检查什么

- DNS A / AAAA / CNAME 解析
- HTTPS 证书、有效期、签发机构和证书域名
- HTTP 到 HTTPS、旧域名到新域名的跳转链
- 首页状态码、响应时间、页面标题和描述
- 首页图片资源的 404 / 非 200 状态
- 页面中的 HTTP 混合内容
- 常见安全响应头
- 汇总评分、问题数量和修复建议

> 在线检测只检查首页及其 HTML 中直接引用的图片资源，不会自动遍历整站。数据库替换、文件权限、缓存、伪静态、计划任务等服务器内部项目，需要使用服务器端自查脚本。

## 部署在线接口

将 `migration-check.php` 上传到工具箱可访问目录，例如：

```text
/www/wwwroot/webtools/migration-check.php
```

请求示例：

```bash
curl 'https://webtools.webfixer.cn/migration-check.php?url=example.com'
```

返回 JSON。建议服务器已启用：

- PHP cURL
- OpenSSL
- mbstring
- JSON

接口会限制目标域名只能是公网域名，不允许直接探测内网地址、保留地址或本地地址。

## 服务器端自查

### 1. 下载并上传

下载 `downloads/migrate-selfcheck.php`，上传到目标网站根目录，例如：

```text
/www/wwwroot/example.com/migrate-selfcheck.php
```

### 2. 设置访问密钥

推荐通过环境变量设置：

```bash
export MIGRATE_SELFCHECK_KEY='替换为32位以上随机字符串'
```

也可以直接修改脚本中的：

```php
const ACCESS_KEY = 'CHANGE_ME_TO_A_RANDOM_KEY';
```

数据库配置建议通过环境变量传入：

```text
MIGRATE_DB_HOST
MIGRATE_DB_PORT
MIGRATE_DB_NAME
MIGRATE_DB_USER
MIGRATE_DB_PASS
MIGRATE_DB_PREFIX
```

### 3. 运行

浏览器访问：

```text
https://example.com/migrate-selfcheck.php?key=你的密钥&old-domain=old.example.com&new-domain=new.example.com
```

命令行运行：

```bash
php migrate-selfcheck.php \
  --key=你的密钥 \
  --old-domain=old.example.com \
  --new-domain=new.example.com
```

脚本只读取文件、权限和数据库元数据，不修改、不删除、不写入任何业务数据，也不会输出数据库密码。

### 4. 检查完成后删除

自查完成后，请立即删除 `migrate-selfcheck.php`，避免被他人重复访问。

## 安全说明

- 服务器端脚本必须设置强随机密钥。
- 不要把数据库密码写进公开仓库。
- 不要把脚本长期保留在网站根目录。
- 数据库检查只统计命中数量和表名、字段名，不导出业务数据。
- 在线接口会拒绝内网、保留地址和本地地址，避免被用于内网探测。

## 许可证

MIT License
