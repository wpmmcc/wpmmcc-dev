//! Built-in login-free official `.tplpkg` starter templates (`web`, `script`, `ai-llm`, `monorepo`, `app`, `hardware`).

use std::fs;
use std::path::Path;

use chrono::Utc;
use uuid::Uuid;
use wpmmcc_protocol::{
    OfficialTemplateSummary, ProjectMode, ProjectProfile, TemplateImportReport, WpmmccProject,
};

use crate::{
    PmError, atomic_write_bytes, atomic_write_json, render_agents_md, render_charter_md,
    render_constitution_md, render_default_skill_md,
};

#[path = "official_templates_batch2.rs"]
mod official_templates_batch2;
use official_templates_batch2::OFFICIAL_TEMPLATES_BATCH2;

pub(crate) struct OfficialTemplateSpec {
    pub(crate) id: &'static str,
    pub(crate) name: &'static str,
    pub(crate) version: &'static str,
    pub(crate) profile: ProjectProfile,
    pub(crate) category: &'static str,
    pub(crate) description: &'static str,
    pub(crate) tags: &'static [&'static str],
    pub(crate) workspace_toml: &'static str,
    pub(crate) run_json: &'static str,
    pub(crate) env_example: &'static str,
    pub(crate) files: &'static [(&'static str, &'static str)],
}

fn iter_official_templates() -> impl Iterator<Item = &'static OfficialTemplateSpec> {
    OFFICIAL_TEMPLATES
        .iter()
        .chain(OFFICIAL_TEMPLATES_BATCH2.iter())
}

#[cfg(test)]
fn official_template_count() -> usize {
    OFFICIAL_TEMPLATES.len() + OFFICIAL_TEMPLATES_BATCH2.len()
}

const OFFICIAL_TEMPLATES: &[OfficialTemplateSpec] = &[
    // -------------------------------------------------------------------------
    // Web (5): fullstack, wordpress-cms, headless-cms, astro-docs, admin-saas
    // -------------------------------------------------------------------------
    OfficialTemplateSpec {
        id: "official-web-vite-api",
        name: "现代前后端全栈 Web 起步包",
        version: "1.0.0",
        profile: ProjectProfile::Web,
        category: "fullstack",
        description: "内置零依赖本地 Web 前端 + Python HTTP API 服务与 Caddy 反代配方，支持一键反代抓错预览。",
        tags: &["web", "api", "caddy", "free", "demo"],
        workspace_toml: r#"schema_version = "1.0"
profile = "web"

[[services]]
id = "web"
label = "前端页面 (Web)"
provider = "mise"
workdir = "web"
port = 18310
start_cmd = "python3 -m http.server {{port}}"
health_url = "http://127.0.0.1:{{port}}/"

[services.runtimes]
python = "3.12"

[[services]]
id = "api"
label = "后端接口 (API)"
provider = "uv"
workdir = "api"
port = 18311
start_cmd = "python3 server.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/health"

[services.runtimes]
python = "3.12"

[[services]]
id = "edge"
label = "Caddy 统一网关"
provider = "caddy"
workdir = "web"
port = 18312
health_url = "http://127.0.0.1:{{port:web}}"
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "api_check",
      "label": "API 健康与接口逻辑自检",
      "description": "无需后台启动端口，直接验证后端接口响应结构",
      "command": "python3 api/server.py --check",
      "inputs": [],
      "smoke_command": "python3 api/server.py --check"
    }
  ]
}
"#,
        env_example: "# Web 全栈环境变量示例\nAPP_ENV=development\nWEB_PORT=18310\nAPI_PORT=18311\n",
        files: &[
            (
                "web/index.html",
                r#"<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>{{project_name}}</title></head>
<body style="font-family:system-ui;padding:2rem;line-height:1.6;">
  <h1>{{project_name}} · 官方免费 Web 全栈模板</h1>
  <p>点击下方按钮验证后端 API 接口（支持直连及反代探针抓错预览）：</p>
  <button onclick="checkApi()">检查 /health</button>
  <pre id="out" style="margin-top:1rem;padding:1rem;background:#f1f5f9;border-radius:8px;">尚未请求</pre>
  <script>
    async function checkApi() {
      const out = document.getElementById('out');
      try {
        const apiBase = window.__API_BASE__ || (window.location.port === '18310'
          ? (window.location.protocol + '//' + window.location.hostname + ':18311')
          : '');
        const res = await fetch(apiBase + '/health');
        out.textContent = await res.text();
      } catch (err) {
        out.textContent = '请求失败: ' + err;
      }
    }
  </script>
</body>
</html>
"#,
            ),
            (
                "api/server.py",
                r#"import argparse
import http.server
import json
import os
from pathlib import Path
import urllib.parse

BASE_DIR = Path(__file__).resolve().parent


def find_index_html():
    for candidate in (BASE_DIR.parent / "web" / "index.html", BASE_DIR / "web" / "index.html"):
        if candidate.is_file():
            return candidate
    return None


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        parsed_path = urllib.parse.urlsplit(self.path).path
        if parsed_path in ("/", "/index.html"):
            index_file = find_index_html()
            if index_file is not None:
                body = index_file.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
        payload = json.dumps({"ok": True, "path": self.path, "service": "official-web-api"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(payload)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("PORT", os.environ.get("WPMMCC_PORT", "18311"))),
    )
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        print(json.dumps({"ok": True, "service": "official-web-api", "health": "/health"}))
        return
    host = os.environ.get("BIND_HOST", "127.0.0.1")
    http.server.HTTPServer((host, args.port), Handler).serve_forever()

if __name__ == "__main__":
    main()
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-web-wordpress-cms",
        name: "WordPress 建站与企业官网 CMS 编排模板",
        version: "1.0.0",
        profile: ProjectProfile::Web,
        category: "cms",
        description: "基于官方 OCI 镜像（WordPress PHP 8.3 + MariaDB 11 + Caddy）编排的免登录建站起步包，内置 MIT 经典主题、插件自动挂载、本地 PHP/Python 实时预览与离线语法自检。",
        tags: &["web", "cms", "wordpress", "mariadb", "caddy", "free", "demo"],
        workspace_toml: r#"schema_version = "1.0"
profile = "web"

[[services]]
id = "cms"
label = "WordPress + MariaDB 容器"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18340
health_url = "http://127.0.0.1:{{port}}/"

[[services]]
id = "theme-dev"
label = "WordPress 主题与插件实时预览服务 (PHP/Python)"
provider = "mise"
workdir = "."
port = 18342
start_cmd = "python3 scripts/wp_theme_dev_server.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/health"

[services.runtimes]
python = "3.12"

[[services]]
id = "edge"
label = "Caddy 站点网关"
provider = "caddy"
workdir = "deploy"
port = 18341
health_url = "http://127.0.0.1:{{port:theme-dev}}"
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "cms_check",
      "label": "WordPress 编排、主题结构与 PHP 语法离线自检",
      "description": "无需启动 Docker/Podman 即可校验 Compose、Caddyfile、theme.json 与全部 PHP 文件语法",
      "command": "python3 scripts/check_cms.py",
      "inputs": [],
      "smoke_command": "python3 scripts/check_cms.py"
    }
  ]
}
"#,
        env_example: "# WordPress CMS 生产环境变量模板（真实数据库口令请通过桌面端「安全与密钥」托管至 OS Keyring）\nAPP_ENV=production\nAPP_PORT=8080\nWORDPRESS_DB_HOST=mariadb:3306\nWORDPRESS_DB_NAME=wpmmcc_wp\nWORDPRESS_DB_USER=wp_app\n# 数据库应用密码（留空占位，切勿硬编码明文；本地开发启动容器时将自动生成并托管，生产部署请通过安全保险箱或环境变量注入）\nWP_DB_PASS=\"\"\n# MariaDB 管理员根密码（留空占位，切勿硬编码明文）\nWP_DB_ROOT_PASS=\"\"\n",
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  wordpress:
    image: docker.io/library/wordpress:php8.3-apache
    restart: unless-stopped
    depends_on:
      mariadb:
        condition: service_healthy
    environment:
      WORDPRESS_DB_HOST: ${WORDPRESS_DB_HOST:-mariadb:3306}
      WORDPRESS_DB_NAME: ${WORDPRESS_DB_NAME:-wpmmcc_wp}
      WORDPRESS_DB_USER: ${WORDPRESS_DB_USER:-wp_app}
      WORDPRESS_DB_PASSWORD: ${WP_DB_PASS:?configure WP_DB_PASS in OS Keyring}
    ports:
      - "127.0.0.1:${WPMMCC_PORT_CMS:-${APP_PORT:-18340}}:80"
    volumes:
      - wp_content:/var/www/html/wp-content
      - ../wp-content/themes/wpmmcc-starter:/var/www/html/wp-content/themes/wpmmcc-starter
      - ../wp-content/plugins:/var/www/html/wp-content/plugins
    healthcheck:
      test: ["CMD-SHELL", "php -r 'exit(@file_get_contents(\"http://\" . (getenv(\"WP_HEALTH_HOST\") ?: \"127.0.0.1\") . \"/wp-includes/version.php\") === false ? 1 : 0);'"]
      start_period: 20s
      interval: 5s
      timeout: 5s
      retries: 12

  mariadb:
    image: docker.io/library/mariadb:11
    restart: unless-stopped
    environment:
      MARIADB_DATABASE: ${WORDPRESS_DB_NAME:-wpmmcc_wp}
      MARIADB_USER: ${WORDPRESS_DB_USER:-wp_app}
      MARIADB_PASSWORD: ${WP_DB_PASS:?configure WP_DB_PASS in OS Keyring}
      MARIADB_ROOT_PASSWORD: ${WP_DB_ROOT_PASS:?configure WP_DB_ROOT_PASS in OS Keyring}
    volumes:
      - mariadb_data:/var/lib/mysql
    healthcheck:
      test: ["CMD", "healthcheck.sh", "--su-mysql", "--connect", "--innodb_initialized"]
      start_period: 30s
      interval: 5s
      timeout: 5s
      retries: 12

volumes:
  wp_content:
  mariadb_data:
"#,
            ),
            (
                "deploy/Caddyfile",
                r#":8080 {
	encode gzip
	reverse_proxy wordpress:80
}
"#,
            ),
            (
                "wp-content/themes/wpmmcc-starter/style.css",
                r#"/*
Theme Name: WPMMCC Starter ({{project_name}})
Author: wpmmcc-dev
Description: Minimal MIT-licensed original starter theme skeleton generated by wpmmcc-dev.
Version: 1.0.0
License: MIT
Text Domain: wpmmcc-starter
*/

:root {
  --brand-accent: #059669;
  --surface-bg: #f8fafc;
  --card-bg: #ffffff;
  --ink-primary: #0f172a;
  --ink-muted: #475569;
  --border-subtle: #e2e8f0;
}

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  background: var(--surface-bg);
  color: var(--ink-primary);
  line-height: 1.65;
}

.site-header {
  background: var(--card-bg);
  border-bottom: 1px solid var(--border-subtle);
  padding: 1.5rem 2rem;
}

.site-header h1 {
  margin: 0;
  font-size: 1.6rem;
  color: var(--brand-accent);
}

.site-description {
  margin: 0.35rem 0 0;
  color: var(--ink-muted);
  font-size: 0.95rem;
}

.site-main {
  max-width: 860px;
  margin: 2rem auto;
  padding: 0 1.5rem;
}

.entry-card {
  background: var(--card-bg);
  border: 1px solid var(--border-subtle);
  border-radius: 12px;
  padding: 1.5rem;
  margin-bottom: 1.25rem;
}

.entry-card h2 {
  margin-top: 0;
  color: var(--ink-primary);
}

.site-footer {
  border-top: 1px solid var(--border-subtle);
  padding: 1.5rem 2rem;
  text-align: center;
  color: var(--ink-muted);
  font-size: 0.9rem;
}
"#,
            ),
            (
                "wp-content/themes/wpmmcc-starter/theme.json",
                r##"{
  "$schema": "https://schemas.wp.org/trunk/theme.json",
  "version": 2,
  "settings": {
    "color": {
      "palette": [
        { "slug": "brand", "color": "#059669", "name": "Brand" },
        { "slug": "ink", "color": "#0f172a", "name": "Ink" },
        { "slug": "surface", "color": "#f8fafc", "name": "Surface" }
      ]
    },
    "layout": {
      "contentSize": "860px",
      "wideSize": "1120px"
    }
  }
}
"##,
            ),
            (
                "wp-content/themes/wpmmcc-starter/functions.php",
                r#"<?php
/**
 * WPMMCC Starter Theme Functions (MIT License, 100% original).
 */

declare(strict_types=1);

if (!function_exists('wpmmcc_starter_setup')) {
    function wpmmcc_starter_setup(): void
    {
        if (function_exists('add_theme_support')) {
            add_theme_support('title-tag');
        }
    }
}
add_action('after_setup_theme', 'wpmmcc_starter_setup');

if (!function_exists('wpmmcc_starter_enqueue_assets')) {
    function wpmmcc_starter_enqueue_assets(): void
    {
        wp_enqueue_style('wpmmcc-starter-style', get_stylesheet_uri(), [], '1.0.0');
    }
}
add_action('wp_enqueue_scripts', 'wpmmcc_starter_enqueue_assets');
"#,
            ),
            (
                "wp-content/themes/wpmmcc-starter/header.php",
                r#"<?php
/**
 * WPMMCC Starter Header Template (MIT License).
 */
?>
<!doctype html>
<html <?php language_attributes(); ?>>
<head>
  <meta charset="<?php bloginfo('charset'); ?>">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title><?php bloginfo('name'); ?></title>
  <?php wp_head(); ?>
</head>
<body>
  <header class="site-header">
    <h1><?php bloginfo('name'); ?></h1>
    <p class="site-description"><?php bloginfo('description'); ?></p>
  </header>
"#,
            ),
            (
                "wp-content/themes/wpmmcc-starter/footer.php",
                r#"<?php
/**
 * WPMMCC Starter Footer Template (MIT License).
 */
?>
  <footer class="site-footer">
    <p><?php echo esc_html('Powered by wpmmcc-starter (MIT) · '); ?><?php bloginfo('name'); ?></p>
  </footer>
  <?php wp_footer(); ?>
</body>
</html>
"#,
            ),
            (
                "wp-content/themes/wpmmcc-starter/index.php",
                r#"<?php
/**
 * WPMMCC Starter Main Index Template (MIT License).
 */

get_header();
?>
  <main class="site-main">
    <?php if (have_posts()) : ?>
      <?php while (have_posts()) : ?>
        <?php the_post(); ?>
        <article class="entry-card">
          <h2><?php the_title(); ?></h2>
          <div class="entry-content">
            <?php the_content(); ?>
          </div>
        </article>
      <?php endwhile; ?>
    <?php else : ?>
      <article class="entry-card">
        <p><?php echo esc_html('暂无文章内容，请先发布页面或插件模块。'); ?></p>
      </article>
    <?php endif; ?>
  </main>
<?php
get_footer();
"#,
            ),
            (
                "wp-content/plugins/README.md",
                "# WordPress Plugins Directory (MIT)\n\nPlace custom plugins for **{{project_name}}** under `wp-content/plugins/<plugin-slug>/<plugin-slug>.php`.\n\n- Both `deploy/docker-compose.yml` (WordPress OCI container) and `scripts/wp_shim.php` (local live preview) automatically mount and load `wp-content/plugins/*/*.php`.\n- Run `python3 scripts/check_cms.py` to syntax-check every PHP file across `wp-content/` and `scripts/`.\n",
            ),
            (
                "scripts/wp_shim.php",
                r#"<?php
/**
 * Lightweight MIT PHP WordPress Runtime Shim for local theme & plugin preview.
 * 100% original MIT code — zero GPL/AGPL code embedded.
 */

declare(strict_types=1);

$wpmmccProjectRoot = dirname(__DIR__);
$wpmmccThemeDir = $wpmmccProjectRoot . '/wp-content/themes/wpmmcc-starter';

$wpmmccSiteName = 'WPMMCC Starter';
$wpmmccMetaPath = $wpmmccProjectRoot . '/wpmmcc.json';
if (is_file($wpmmccMetaPath)) {
    $rawMeta = file_get_contents($wpmmccMetaPath);
    if ($rawMeta !== false) {
        $decoded = json_decode($rawMeta, true);
        if (is_array($decoded) && isset($decoded['name']) && is_string($decoded['name']) && trim($decoded['name']) !== '') {
            $wpmmccSiteName = $decoded['name'];
        }
    }
}

$GLOBALS['wpmmcc_site'] = [
    'name' => $wpmmccSiteName,
    'description' => 'MIT WordPress Starter Theme & Plugin Local Live Preview',
    'charset' => 'UTF-8',
    'url' => '/',
];
$GLOBALS['wpmmcc_actions'] = [];
$GLOBALS['wpmmcc_filters'] = [];
$GLOBALS['wpmmcc_styles'] = [];
$GLOBALS['wpmmcc_styles_printed'] = false;
$GLOBALS['wpmmcc_theme_dir'] = $wpmmccThemeDir;
$GLOBALS['wpmmcc_posts'] = [
    [
        'id' => 1,
        'title' => '欢迎使用 ' . $wpmmccSiteName,
        'content' => '<p>这是由本地轻量 PHP 预览引擎渲染的 MIT 主题骨架，可直接修改 <code>wp-content/themes/wpmmcc-starter/</code> 与 <code>wp-content/plugins/</code> 并即时刷新预览。</p>',
    ],
    [
        'id' => 2,
        'title' => '生产交付与容器编排就绪',
        'content' => '<p>本模板内置标准 <code>deploy/docker-compose.yml</code>（WordPress PHP 8.3 + MariaDB 11）与 <code>deploy/Caddyfile</code>，通过安全体检后即可导出独立生产交付包。</p>',
    ],
];
$GLOBALS['wpmmcc_post_cursor'] = -1;
$GLOBALS['wpmmcc_current_post'] = null;

function add_action(string $hook, callable $callback, int $priority = 10): void
{
    $GLOBALS['wpmmcc_actions'][$hook][$priority][] = $callback;
}

function do_action(string $hook, mixed ...$args): void
{
    if (!isset($GLOBALS['wpmmcc_actions'][$hook])) {
        return;
    }
    $priorities = $GLOBALS['wpmmcc_actions'][$hook];
    ksort($priorities);
    foreach ($priorities as $callbacks) {
        foreach ($callbacks as $callback) {
            $callback(...$args);
        }
    }
}

function add_filter(string $hook, callable $callback, int $priority = 10): void
{
    $GLOBALS['wpmmcc_filters'][$hook][$priority][] = $callback;
}

function apply_filters(string $hook, mixed $value, mixed ...$args): mixed
{
    if (!isset($GLOBALS['wpmmcc_filters'][$hook])) {
        return $value;
    }
    $priorities = $GLOBALS['wpmmcc_filters'][$hook];
    ksort($priorities);
    foreach ($priorities as $callbacks) {
        foreach ($callbacks as $callback) {
            $value = $callback($value, ...$args);
        }
    }
    return $value;
}

function get_template_directory(): string
{
    return (string) $GLOBALS['wpmmcc_theme_dir'];
}

function get_stylesheet_uri(): string
{
    return '/style.css';
}

function wp_enqueue_style(
    string $handle,
    string $src = '',
    array $deps = [],
    string|bool $ver = false,
    string $media = 'all'
): void {
    $href = $src !== '' ? $src : get_stylesheet_uri();
    $GLOBALS['wpmmcc_styles'][$handle] = [
        'href' => $href,
        'media' => $media,
    ];
}

function esc_html(string $text): string
{
    return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function esc_attr(string $text): string
{
    return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function esc_url(string $url): string
{
    $clean = trim($url);
    if ($clean === '') {
        return '';
    }
    if (preg_match('/^(https?:|\/|#)/i', $clean) !== 1) {
        return '';
    }
    return htmlspecialchars($clean, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function language_attributes(): void
{
    echo 'lang="zh-CN"';
}

function bloginfo(string $show = ''): void
{
    $key = $show === '' ? 'name' : $show;
    $site = $GLOBALS['wpmmcc_site'];
    $val = isset($site[$key]) ? (string) $site[$key] : '';
    echo esc_html($val);
}

function wp_head(): void
{
    if (!$GLOBALS['wpmmcc_styles_printed']) {
        foreach ($GLOBALS['wpmmcc_styles'] as $handle => $style) {
            $href = esc_url((string) $style['href']);
            $media = esc_attr((string) $style['media']);
            $id = esc_attr($handle . '-css');
            if ($href !== '') {
                echo '<link rel="stylesheet" id="' . $id . '" href="' . $href . '" media="' . $media . '">' . "\n";
            }
        }
        $GLOBALS['wpmmcc_styles_printed'] = true;
    }
    do_action('wp_head');
}

function wp_footer(): void
{
    do_action('wp_footer');
}

function get_header(?string $name = null): void
{
    $dir = get_template_directory();
    $file = ($name !== null && $name !== '') ? ($dir . '/header-' . $name . '.php') : ($dir . '/header.php');
    if (is_file($file)) {
        require $file;
    }
}

function get_footer(?string $name = null): void
{
    $dir = get_template_directory();
    $file = ($name !== null && $name !== '') ? ($dir . '/footer-' . $name . '.php') : ($dir . '/footer.php');
    if (is_file($file)) {
        require $file;
    }
}

function have_posts(): bool
{
    return ($GLOBALS['wpmmcc_post_cursor'] + 1) < count($GLOBALS['wpmmcc_posts']);
}

function the_post(): void
{
    $GLOBALS['wpmmcc_post_cursor']++;
    $idx = $GLOBALS['wpmmcc_post_cursor'];
    $GLOBALS['wpmmcc_current_post'] = $GLOBALS['wpmmcc_posts'][$idx] ?? null;
}

function the_title(string $before = '', string $after = '', bool $display = true): string
{
    $post = $GLOBALS['wpmmcc_current_post'];
    $raw = is_array($post) && isset($post['title']) ? (string) $post['title'] : '';
    $filtered = (string) apply_filters('the_title', $raw);
    $out = $before . esc_html($filtered) . $after;
    if ($display) {
        echo $out;
    }
    return $out;
}

function get_the_content(): string
{
    $post = $GLOBALS['wpmmcc_current_post'];
    return is_array($post) && isset($post['content']) ? (string) $post['content'] : '';
}

function the_content(): void
{
    $content = (string) apply_filters('the_content', get_the_content());
    echo $content;
}

// Auto-load every custom plugin matching wp-content/plugins/*/*.php
$pluginFiles = glob($wpmmccProjectRoot . '/wp-content/plugins/*/*.php');
if (is_array($pluginFiles)) {
    sort($pluginFiles);
    foreach ($pluginFiles as $pluginFile) {
        if (is_file($pluginFile)) {
            require_once $pluginFile;
        }
    }
}

// Load active starter theme functions.php
$functionsFile = $wpmmccThemeDir . '/functions.php';
if (is_file($functionsFile)) {
    require_once $functionsFile;
}

do_action('after_setup_theme');
do_action('init');
do_action('wp_enqueue_scripts');

// Render starter theme index.php
$indexFile = $wpmmccThemeDir . '/index.php';
if (is_file($indexFile)) {
    require $indexFile;
}
"#,
            ),
            (
                "scripts/wp_theme_dev_server.py",
                r#"import argparse
import html
import http.server
import json
import mimetypes
import os
from pathlib import Path
import shutil
import subprocess
import urllib.parse

PROJECT_ROOT = Path(__file__).resolve().parent.parent
THEME_DIR = (PROJECT_ROOT / "wp-content" / "themes" / "wpmmcc-starter").resolve()
SHIM_PATH = PROJECT_ROOT / "scripts" / "wp_shim.php"


def read_project_name() -> str:
    meta = PROJECT_ROOT / "wpmmcc.json"
    if meta.is_file():
        try:
            data = json.loads(meta.read_text(encoding="utf-8"))
            name = data.get("name")
            if isinstance(name, str) and name.strip():
                return name.strip()
        except Exception:
            pass
    return "WPMMCC Starter"


def render_fallback_html() -> bytes:
    title = html.escape(read_project_name())
    body = (
        "<!doctype html>\n"
        "<html lang=\"zh-CN\">\n"
        "<head>\n"
        "  <meta charset=\"utf-8\">\n"
        "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"  <title>{title}</title>\n"
        "  <link rel=\"stylesheet\" href=\"/style.css\">\n"
        "</head>\n"
        "<body>\n"
        "  <header class=\"site-header\">\n"
        f"    <h1>{title}</h1>\n"
        "    <p class=\"site-description\">WordPress MIT Starter Theme Preview (Fallback Mode)</p>\n"
        "  </header>\n"
        "  <main class=\"site-main\">\n"
        "    <article class=\"entry-card\">\n"
        "      <h2>本地实时预览就绪</h2>\n"
        "      <p>当前环境未检测到 PHP CLI，已自动回退至静态预览模式。安装 PHP 或启动容器编排后即可渲染完整 PHP 模板与插件钩子。</p>\n"
        "    </article>\n"
        "  </main>\n"
        "  <footer class=\"site-footer\"><p>Powered by wpmmcc-starter (MIT)</p></footer>\n"
        "</body>\n"
        "</html>\n"
    )
    return body.encode("utf-8")


class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True


class WpThemePreviewHandler(http.server.BaseHTTPRequestHandler):
    def _send(self, code: int, content_type: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _serve_theme_rel(self, rel_path: str) -> None:
        cleaned = urllib.parse.unquote(rel_path).lstrip("/")
        if not cleaned or ".." in Path(cleaned).parts:
            self._send(403, "text/plain; charset=utf-8", b"Forbidden path")
            return
        candidate = (THEME_DIR / cleaned).resolve()
        try:
            candidate.relative_to(THEME_DIR)
        except ValueError:
            self._send(403, "text/plain; charset=utf-8", b"Forbidden path")
            return
        if not candidate.is_file():
            self._send(404, "text/plain; charset=utf-8", b"Not Found")
            return
        ctype, _ = mimetypes.guess_type(str(candidate))
        if not ctype:
            ctype = "application/octet-stream"
        elif ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype = f"{ctype}; charset=utf-8"
        self._send(200, ctype, candidate.read_bytes())

    def do_GET(self) -> None:
        route = urllib.parse.urlsplit(self.path).path

        if route == "/health":
            payload = json.dumps(
                {
                    "ok": True,
                    "service": "wp-theme-dev",
                    "php_available": bool(shutil.which("php")),
                },
                ensure_ascii=False,
            ).encode("utf-8")
            self._send(200, "application/json; charset=utf-8", payload)
            return

        if route == "/style.css":
            style_path = THEME_DIR / "style.css"
            if not style_path.is_file():
                self._send(404, "text/plain; charset=utf-8", b"style.css not found")
                return
            self._send(200, "text/css; charset=utf-8", style_path.read_bytes())
            return

        if route.startswith("/assets/"):
            self._serve_theme_rel(route[len("/assets/"):])
            return

        if route.startswith("/theme/"):
            self._serve_theme_rel(route[len("/theme/"):])
            return

        if route in ("/", "/index.php"):
            php_bin = shutil.which("php")
            if php_bin:
                proc = subprocess.run(
                    [php_bin, str(SHIM_PATH)],
                    cwd=str(PROJECT_ROOT),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if proc.returncode == 0:
                    self._send(200, "text/html; charset=utf-8", proc.stdout.encode("utf-8"))
                else:
                    err_text = (proc.stderr or proc.stdout or "PHP render failed").encode("utf-8")
                    self._send(500, "text/plain; charset=utf-8", err_text)
                return
            self._send(200, "text/html; charset=utf-8", render_fallback_html())
            return

        self._send(404, "text/plain; charset=utf-8", b"Not Found")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("PORT", os.environ.get("WPMMCC_PORT", "18342"))),
    )
    args = parser.parse_args()
    bind_host = os.environ.get("BIND_HOST", "127.0.0.1")
    server = ReusableThreadingHTTPServer((bind_host, args.port), WpThemePreviewHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
"#,
            ),
            (
                "scripts/check_cms.py",
                r#"import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

required = [
    "deploy/docker-compose.yml",
    "deploy/Caddyfile",
    "wp-content/themes/wpmmcc-starter/style.css",
    "wp-content/themes/wpmmcc-starter/theme.json",
    "wp-content/themes/wpmmcc-starter/functions.php",
    "wp-content/themes/wpmmcc-starter/header.php",
    "wp-content/themes/wpmmcc-starter/footer.php",
    "wp-content/themes/wpmmcc-starter/index.php",
    ".env.prod.example",
]
missing = [p for p in required if not os.path.isfile(p)]
if missing:
    raise SystemExit(f"Missing CMS files: {missing}")

with open("deploy/docker-compose.yml", "r", encoding="utf-8") as fh:
    compose = fh.read()
assert "docker.io/library/wordpress:php8.3-apache" in compose
assert "docker.io/library/mariadb:11" in compose
assert "wp-content/themes/wpmmcc-starter" in compose
assert "wp-content/plugins" in compose

with open("wp-content/themes/wpmmcc-starter/theme.json", "r", encoding="utf-8") as fh:
    theme_json = json.load(fh)
assert isinstance(theme_json, dict) and theme_json.get("version") == 2

php_linted = 0
php_bin = shutil.which("php")
if php_bin:
    php_files = []
    for base in ("wp-content", "scripts"):
        root = Path(base)
        if root.is_dir():
            php_files.extend(sorted(str(p) for p in root.rglob("*.php")))
    lint_fallback_code = (
        "$p = getenv('PHP_LINT_FILE'); "
        "if (!$p || !is_file($p)) { fwrite(STDERR, 'Missing file\n'); exit(1); } "
        "try { token_get_all((string) file_get_contents($p), TOKEN_PARSE); } "
        "catch (ParseError $e) { fwrite(STDERR, $e->getMessage() . ' on line ' . $e->getLine() . \"\n\"); exit(1); }"
    )
    for php_file in php_files:
        res = subprocess.run(
            [php_bin, "-l", php_file],
            capture_output=True,
            text=True,
        )
        combined = f"{res.stdout}{res.stderr}"
        if res.returncode != 0 and "Failed opening required '-l'" in combined:
            env = dict(os.environ)
            env["PHP_LINT_FILE"] = php_file
            res = subprocess.run(
                [php_bin, "-r", lint_fallback_code],
                env=env,
                capture_output=True,
                text=True,
            )
        if res.returncode != 0:
            sys.stderr.write(f"PHP lint failed for {php_file}:\n{res.stdout}{res.stderr}\n")
            raise SystemExit(res.returncode or 1)
        php_linted += 1

print(json.dumps({
    "ok": True,
    "template": "official-web-wordpress-cms",
    "project": "{{project_slug}}",
    "checked_files": len(required),
    "php_linted": php_linted,
}, ensure_ascii=False))
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-web-headless-cms",
        name: "Directus 无头 CMS 与内容中台模板",
        version: "1.0.0",
        profile: ProjectProfile::Web,
        category: "cms",
        description: "官方 Directus 11 + PostgreSQL 16 OCI 镜像编排与 Caddy 反代配方，开箱支持 REST/GraphQL 内容中台与离线结构校验。",
        tags: &["web", "cms", "directus", "headless", "postgres", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "web"

[[services]]
id = "cms"
label = "Directus + PostgreSQL 容器"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18345
health_url = "http://127.0.0.1:{{port}}/server/health"

[services.runtimes]
python = "3.12"

[[services]]
id = "edge"
label = "Caddy API 网关"
provider = "caddy"
workdir = "deploy"
port = 18346
health_url = "http://127.0.0.1:{{port:cms}}"
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "headless_check",
      "label": "Headless CMS 编排与契约离线自检",
      "description": "离线校验 Directus + PostgreSQL Compose、Caddyfile 与环境变量模板",
      "command": "python3 scripts/check_headless_cms.py",
      "inputs": [],
      "smoke_command": "python3 scripts/check_headless_cms.py"
    }
  ]
}
"#,
        env_example: "# Directus 无头 CMS 生产环境变量模板（请在系统钥匙串保管 DIRECTUS_KEY / DIRECTUS_ADMIN_PASS / PG_PASS）\nAPP_ENV=production\nAPP_PORT=8055\nPOSTGRES_DB=directus\nPOSTGRES_USER=directus_app\nPUBLIC_URL=https://cms.example.com\n",
        files: &[
            (
                "deploy/docker-compose.yml",
                r#"services:
  directus:
    image: docker.io/directus/directus:11
    restart: unless-stopped
    depends_on:
      postgres:
        condition: service_healthy
    environment:
      SECRET: ${DIRECTUS_KEY:?configure DIRECTUS_KEY in OS Keyring}
      ADMIN_EMAIL: ${DIRECTUS_ADMIN_EMAIL:-admin@example.com}
      ADMIN_PASSWORD: ${DIRECTUS_ADMIN_PASS:?configure DIRECTUS_ADMIN_PASS in OS Keyring}
      DB_CLIENT: pg
      DB_HOST: postgres
      DB_PORT: 5432
      DB_DATABASE: ${POSTGRES_DB:-directus}
      DB_USER: ${POSTGRES_USER:-directus_app}
      DB_PASSWORD: ${PG_PASS:?configure PG_PASS in OS Keyring}
      PUBLIC_URL: ${PUBLIC_URL:-https://cms.example.com}
    ports:
      - "127.0.0.1:${WPMMCC_PORT_CMS:-${APP_PORT:-18345}}:8055"
    volumes:
      - directus_uploads:/directus/uploads
      - ../extensions:/directus/extensions
    healthcheck:
      test: ["CMD", "node", "-e", "fetch('http://${DIRECTUS_HEALTH_HOST:-127.0.0.1}:8055/server/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
      interval: 30s
      timeout: 5s
      retries: 3

  postgres:
    image: docker.io/library/postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: ${POSTGRES_DB:-directus}
      POSTGRES_USER: ${POSTGRES_USER:-directus_app}
      POSTGRES_PASSWORD: ${PG_PASS:?configure PG_PASS in OS Keyring}
    volumes:
      - pg_data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${POSTGRES_USER:-directus_app} -d ${POSTGRES_DB:-directus}"]
      interval: 15s
      timeout: 5s
      retries: 5

volumes:
  directus_uploads:
  pg_data:
"#,
            ),
            (
                "deploy/Caddyfile",
                r#":8080 {
	encode gzip
	reverse_proxy directus:8055
}
"#,
            ),
            (
                "extensions/.gitkeep",
                "",
            ),
            (
                "extensions/README.md",
                "# Directus Custom Extensions\n\nPlace custom MIT/Apache Directus extensions for {{project_name}} here.\n",
            ),
            (
                "scripts/check_headless_cms.py",
                r#"import json
import os

required = [
    "deploy/docker-compose.yml",
    "deploy/Caddyfile",
    "extensions/README.md",
    ".env.prod.example",
]
missing = [p for p in required if not os.path.isfile(p)]
if missing:
    raise SystemExit(f"Missing Headless CMS files: {missing}")

with open("deploy/docker-compose.yml", "r", encoding="utf-8") as fh:
    compose = fh.read()
assert "docker.io/directus/directus:11" in compose
assert "docker.io/library/postgres:16-alpine" in compose

print(json.dumps({
    "ok": True,
    "template": "official-web-headless-cms",
    "project": "{{project_slug}}",
    "checked_files": len(required),
}, ensure_ascii=False))
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-web-astro-docs",
        name: "静态文档站与技术博客起步包 (Docs & Blog)",
        version: "1.0.0",
        profile: ProjectProfile::Web,
        category: "docs-blog",
        description: "零依赖 Markdown/HTML 静态文档站与博客模板，内置 Python 静态生成脚本与 Caddy 静态站配置。",
        tags: &["web", "docs-blog", "docs", "blog", "static", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "web"

[[services]]
id = "docs"
label = "静态文档站点"
provider = "mise"
workdir = "dist"
port = 18350
start_cmd = "python3 -m http.server {{port}}"
health_url = "http://127.0.0.1:{{port}}/"

[services.runtimes]
python = "3.12"

[[services]]
id = "edge"
label = "Caddy 静态托管网关"
provider = "caddy"
workdir = "deploy"
port = 18351
health_url = "http://127.0.0.1:{{port:docs}}"
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "build_docs",
      "label": "构建静态文档站点并校验页面",
      "description": "扫描 content/ Markdown 文档并生成 dist/index.html",
      "command": "python3 scripts/build_docs.py",
      "inputs": [],
      "smoke_command": "python3 scripts/build_docs.py"
    }
  ]
}
"#,
        env_example: "# 静态文档与博客环境变量模板\nAPP_ENV=production\nAPP_PORT=18350\nSITE_BASE_URL=https://docs.example.com\n",
        files: &[
            (
                "content/index.md",
                "# {{project_name}}\n\n欢迎来到 {{project_name}} 官方文档与博客。\n",
            ),
            (
                "content/getting-started.md",
                "# 快速开始\n\n运行 `python3 scripts/build_docs.py` 生成静态页面。\n",
            ),
            (
                "dist/index.html",
                "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>{{project_name}} Docs</title></head><body><h1>{{project_name}} · Docs &amp; Blog</h1><p>Static starter ready.</p></body></html>\n",
            ),
            (
                "deploy/Caddyfile",
                ":8080 {\n\troot * /srv/dist\n\tfile_server\n}\n",
            ),
            (
                "scripts/build_docs.py",
                r##"import glob
import html
import json
import os

pages = sorted(glob.glob("content/*.md"))
assert pages, "content/*.md must not be empty"
os.makedirs("dist", exist_ok=True)
items = []
for p in pages:
    with open(p, "r", encoding="utf-8") as fh:
        first_line = fh.readline().strip().lstrip("# ").strip() or os.path.basename(p)
    items.append((os.path.basename(p), first_line))

links = "\n".join(
    f"<li><strong>{html.escape(title)}</strong> (<code>{html.escape(name)}</code>)</li>"
    for name, title in items
)
out_html = (
    "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
    "<title>{{project_name}} Docs</title></head>"
    "<body style=\"font-family:system-ui;padding:2rem;line-height:1.6\">"
    "<h1>{{project_name}} · Docs &amp; Blog</h1>"
    f"<ul>{links}</ul></body></html>\n"
)
with open("dist/index.html", "w", encoding="utf-8") as fh:
    fh.write(out_html)

print(json.dumps({"ok": True, "project": "{{project_slug}}", "pages": len(items)}, ensure_ascii=False))
"##,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-web-admin-saas",
        name: "企业管理后台与 SaaS 控制台模板",
        version: "1.0.0",
        profile: ProjectProfile::Web,
        category: "admin-saas",
        description: "开箱即用的 SaaS 管理台前端页面 + Python 业务统计 API 起步包，内置接口健康与分页结构离线自检。",
        tags: &["web", "admin-saas", "dashboard", "api", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "web"

[[services]]
id = "web"
label = "管理后台前端"
provider = "mise"
workdir = "web"
port = 18355
start_cmd = "python3 -m http.server {{port}}"
health_url = "http://127.0.0.1:{{port}}/"

[services.runtimes]
python = "3.12"

[[services]]
id = "api"
label = "SaaS 后台 API"
provider = "uv"
workdir = "api"
port = 18356
start_cmd = "python3 admin_api.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/health"

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "admin_check",
      "label": "SaaS 后台接口契约自检",
      "description": "离线验证管理后台统计与租户列表 API 响应格式",
      "command": "python3 api/admin_api.py --check",
      "inputs": [],
      "smoke_command": "python3 api/admin_api.py --check"
    }
  ]
}
"#,
        env_example: "# SaaS 管理后台环境变量模板\nAPP_ENV=production\nAPP_PORT=18355\nADMIN_API_PORT=18356\n",
        files: &[
            (
                "web/index.html",
                r#"<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>{{project_name}} · Admin SaaS</title></head>
<body style="font-family:system-ui;padding:2rem;background:#f8fafc;color:#0f172a;">
  <h1>{{project_name}} · 管理后台起步包</h1>
  <p>支持租户概览、指标面板与标准 REST API 接入。</p>
  <pre id="metrics" style="padding:1rem;background:#fff;border:1px solid #e2e8f0;border-radius:8px;">Ready</pre>
</body>
</html>
"#,
            ),
            (
                "api/admin_api.py",
                r#"import argparse
import http.server
import json
import os

METRICS_SNAPSHOT = {
    "ok": True,
    "project": "{{project_slug}}",
    "tenants": 12,
    "active_seats": 48,
}

class AdminHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({**METRICS_SNAPSHOT, "path": self.path}, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--port",
        type=int,
        default=int(
            os.environ.get(
                "PORT",
                os.environ.get("WPMMCC_PORT", os.environ.get("ADMIN_API_PORT", "18356")),
            )
        ),
    )
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        print(json.dumps({**METRICS_SNAPSHOT, "health": "/health"}, ensure_ascii=False))
        return
    host = os.environ.get("BIND_HOST", "127.0.0.1")
    http.server.HTTPServer((host, args.port), AdminHandler).serve_forever()

if __name__ == "__main__":
    main()
"#,
            ),
        ],
    },

    // -------------------------------------------------------------------------
    // Script (2): python-uv, etl-batch
    // -------------------------------------------------------------------------
    OfficialTemplateSpec {
        id: "official-script-python-uv",
        name: "Python 自动化脚本与 CLI 工具包",
        version: "1.0.0",
        profile: ProjectProfile::Script,
        category: "automation",
        description: "面向非前端开发者与小白用户的 Python 脚本模板，内置参数化 run.json 验收表单。",
        tags: &["script", "python", "uv", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "script"

[[services]]
id = "worker"
label = "Python 脚本运行时"
provider = "uv"
workdir = "."

[services.runtimes]
python = "3.12"
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "run_script",
      "label": "运行 Python 示例任务",
      "description": "输入参数后一键执行自动化脚本并查看脱敏输出",
      "command": "python3 src/main.py --mode {{mode}} --target {{target}}",
      "inputs": [
        {
          "name": "mode",
          "label": "执行模式",
          "input_type": "select",
          "default": "summary",
          "required": true,
          "options": ["summary", "dry-run"]
        },
        {
          "name": "target",
          "label": "处理对象",
          "input_type": "text",
          "default": "sample-batch",
          "required": true,
          "options": []
        }
      ],
      "smoke_command": "python3 src/main.py --mode dry-run --target smoke"
    }
  ]
}
"#,
        env_example: "# 脚本环境变量示例（真实密钥请存入系统钥匙串）\nSCRIPT_LOG_LEVEL=INFO\n",
        files: &[(
            "src/main.py",
            r#"import argparse
import json
import platform

def main():
    parser = argparse.ArgumentParser(description="{{project_name}} CLI")
    parser.add_argument("--mode", default="summary")
    parser.add_argument("--target", default="sample")
    args = parser.parse_args()
    print(json.dumps({
        "ok": True,
        "project": "{{project_slug}}",
        "mode": args.mode,
        "target": args.target,
        "python": platform.python_version(),
    }, ensure_ascii=False))

if __name__ == "__main__":
    main()
"#,
        )],
    },
    OfficialTemplateSpec {
        id: "official-script-etl-batch",
        name: "CSV / JSON 批量数据清洗与 ETL 流水线",
        version: "1.0.0",
        profile: ProjectProfile::Script,
        category: "data-etl",
        description: "内置样例 CSV 数据与可参数化 Python 清洗/聚合流水线，支持一键执行统计输出与 JSON 导出。",
        tags: &["script", "data-etl", "csv", "json", "python", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "script"

[[services]]
id = "etl"
label = "Python ETL 批处理"
provider = "uv"
workdir = "."

[services.runtimes]
python = "3.12"

[[services]]
id = "cache-queue"
label = "Redis 批处理状态队列容器"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18380
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "run_etl",
      "label": "运行 CSV 数据清洗与聚合",
      "description": "读取 data/sample.csv 并按所选格式输出统计结果",
      "command": "python3 src/etl.py --input data/sample.csv --format {{format}}",
      "inputs": [
        {
          "name": "format",
          "label": "输出格式",
          "type": "select",
          "default": "summary",
          "required": true,
          "options": ["summary", "json"]
        }
      ],
      "smoke_command": "python3 src/etl.py --input data/sample.csv --format summary"
    }
  ]
}
"#,
        env_example: "# ETL 批处理环境变量模板\nAPP_ENV=production\nETL_BATCH_SIZE=500\n",
        files: &[
            (
                "data/sample.csv",
                "order_id,region,amount,status\nORD-1001,east,120.50,paid\nORD-1002,west,89.00,paid\nORD-1003,east,45.25,refunded\n",
            ),
            (
                "src/etl.py",
                r#"import argparse
import csv
import json
from collections import defaultdict

def run_pipeline(csv_path: str):
    totals = defaultdict(float)
    row_count = 0
    paid_count = 0
    with open(csv_path, "r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            row_count += 1
            if row.get("status") == "paid":
                paid_count += 1
                totals[row.get("region", "unknown")] += float(row.get("amount", "0") or 0)
    return {
        "ok": True,
        "project": "{{project_slug}}",
        "rows_processed": row_count,
        "paid_rows": paid_count,
        "paid_by_region": {k: round(v, 2) for k, v in sorted(totals.items())},
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="data/sample.csv")
    parser.add_argument("--format", default="summary", choices=["summary", "json"])
    args = parser.parse_args()
    result = run_pipeline(args.input)
    result["format"] = args.format
    print(json.dumps(result, ensure_ascii=False))

if __name__ == "__main__":
    main()
"#,
            ),
            (
                "deploy/docker-compose.yml",
                r#"services:
  redis:
    image: docker.io/library/redis:7-alpine
    restart: unless-stopped
    ports:
      - "127.0.0.1:${WPMMCC_PORT_CACHE_QUEUE:-${APP_PORT:-18380}}:6379"
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 5s
      timeout: 3s
      retries: 5
"#,
            ),
        ],
    },

    // -------------------------------------------------------------------------
    // AI / LLM (2): rag, mcp-agent
    // -------------------------------------------------------------------------
    OfficialTemplateSpec {
        id: "official-ai-llm-rag",
        name: "本地 Ollama + RAG 轻量智能体起步包",
        version: "1.0.0",
        profile: ProjectProfile::AiLlm,
        category: "rag",
        description: "预置 uv + Ollama 模型编排配方，支持本地模型与云端 API Key 隔离切换。",
        tags: &["ai-llm", "ollama", "rag", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "ai-llm"

[[services]]
id = "rag-api"
label = "RAG 问答服务"
provider = "uv"
workdir = "."
port = 18320

[services.runtimes]
python = "3.12"

[[services]]
id = "local-llm"
label = "Ollama 本地大模型"
provider = "ollama"
workdir = "."
models = ["llama3.2:3b"]
optional = true

[[services]]
id = "vector-db"
label = "Qdrant 向量检索引擎容器"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18382
health_url = "http://127.0.0.1:{{port}}/healthz"
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "rag_probe",
      "label": "本地知识库检索自检",
      "description": "无需真实 GPU 也可在隔离环境跑通问答检索逻辑",
      "command": "python3 src/rag_demo.py --query {{query}}",
      "inputs": [
        {
          "name": "query",
          "label": "测试提问关键词",
          "input_type": "text",
          "default": "deployment",
          "required": true,
          "options": []
        }
      ],
      "smoke_command": "python3 src/rag_demo.py --query health"
    }
  ]
}
"#,
        env_example: "# 请勿在此填写真实密钥，请前往桌面端「安全与密钥」页面录入 OPENAI_API_KEY\nOLLAMA_BASE_URL=http://ollama:11434\nDEFAULT_MODEL=llama3.2:3b\n",
        files: &[
            (
                "src/rag_demo.py",
                r#"import argparse
import json
import os

KNOWLEDGE = {
    "deployment": "wpmmcc-dev generates a self-contained releases/vX.Y.Z package after passing 5 offline safety checks.",
    "health": "RAG service and secret isolation slots are ready.",
}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--query", default="health")
    args = parser.parse_args()
    answer = KNOWLEDGE.get(args.query, f"Indexed snippet for topic '{args.query}'")
    print(json.dumps({
        "ok": True,
        "query": args.query,
        "has_cloud_key": bool(os.environ.get("OPENAI_API_KEY")),
        "answer": answer,
    }, ensure_ascii=False))

if __name__ == "__main__":
    main()
"#,
            ),
            (
                "deploy/docker-compose.yml",
                r#"services:
  qdrant:
    image: docker.io/qdrant/qdrant:v1.12.1
    restart: unless-stopped
    ports:
      - "127.0.0.1:${WPMMCC_PORT_VECTOR_DB:-${APP_PORT:-18382}}:6333"
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-ai-mcp-agent",
        name: "MCP 工具服务端与多模型智能体模板",
        version: "1.0.0",
        profile: ProjectProfile::AiLlm,
        category: "mcp-agent",
        description: "标准 JSON-RPC / MCP 工具服务端与多 Provider 智能体骨架，秘钥走系统钥匙串隔离注入，支持离线工具契约自检。",
        tags: &["ai-llm", "mcp-agent", "mcp", "ollama", "python", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "ai-llm"

[[services]]
id = "mcp-server"
label = "MCP 工具服务端"
provider = "uv"
workdir = "."
port = 18360

[services.runtimes]
python = "3.12"

[[services]]
id = "local-llm"
label = "Ollama 本地推理"
provider = "ollama"
workdir = "."
models = ["qwen2.5:3b"]
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "mcp_check",
      "label": "MCP 工具清单与多模型路由自检",
      "description": "离线校验 JSON-RPC 工具注册表与密钥槽位准备状态",
      "command": "python3 src/mcp_tool_server.py --check",
      "inputs": [],
      "smoke_command": "python3 src/mcp_tool_server.py --check"
    }
  ]
}
"#,
        env_example: "# 请在桌面端「安全与密钥」录入云端模型凭据（如 OPENAI_API_KEY / ANTHROPIC_API_KEY）\nAPP_ENV=production\nLLM_PROVIDER=ollama\nLLM_MODEL=qwen2.5:3b\n",
        files: &[(
            "src/mcp_tool_server.py",
            r#"import argparse
import json
import os
import sys

TOOLS = [
    {
        "name": "project_ping",
        "description": "Return deterministic agent readiness payload for {{project_name}}.",
        "inputSchema": {"type": "object", "properties": {"topic": {"type": "string"}}},
    },
    {
        "name": "summarize_status",
        "description": "Summarize active provider and runtime configuration safely.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]

def handle_request(req: dict) -> dict:
    method = req.get("method")
    req_id = req.get("id")
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "project": "{{project_slug}}",
            "provider": os.environ.get("LLM_PROVIDER", "ollama"),
            "cloud_key_configured": bool(os.environ.get("OPENAI_API_KEY")),
        },
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        resp = handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        print(json.dumps({
            "ok": True,
            "project": "{{project_slug}}",
            "tool_count": len(resp["result"]["tools"]),
            "tools": [t["name"] for t in resp["result"]["tools"]],
        }, ensure_ascii=False))
        return
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        print(json.dumps(handle_request(req), ensure_ascii=False), flush=True)

if __name__ == "__main__":
    main()
"#,
        )],
    },

    // -------------------------------------------------------------------------
    // Monorepo (2): fullstack, cms-store
    // -------------------------------------------------------------------------
    OfficialTemplateSpec {
        id: "official-monorepo-fullstack",
        name: "多服务 Monorepo 复合工作区模板",
        version: "1.0.0",
        profile: ProjectProfile::Monorepo,
        category: "fullstack-monorepo",
        description: "同时管理 Web 前端、API 后端与可选 Podman Compose 数据库，配套测试台多服务预览切换。",
        tags: &["monorepo", "multi-service", "compose", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "web"
label = "前端控制台"
provider = "mise"
workdir = "apps/web"
port = 18330
start_cmd = "python3 -m http.server {{port}}"
health_url = "http://127.0.0.1:{{port}}/"

[services.runtimes]
python = "3.12"

[[services]]
id = "api"
label = "核心 API 服务"
provider = "uv"
workdir = "services/api"
port = 18331
start_cmd = "python3 server.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/health"

[services.runtimes]
python = "3.12"

[[services]]
id = "db"
label = "PostgreSQL 容器"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18332
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "smoke_check",
      "label": "Monorepo 全栈契约自检",
      "description": "校验 Web 与 API 工程结构完整可用",
      "command": "python3 services/api/server.py --check",
      "inputs": [],
      "smoke_command": "python3 services/api/server.py --check"
    }
  ]
}
"#,
        env_example: "# Monorepo 生产环境变量模板\nPOSTGRES_DB=app_main\nAPI_PORT=18331\nWEB_PORT=18330\n",
        files: &[
            (
                "apps/web/index.html",
                "<!doctype html><html><body><h1>{{project_name}} · Monorepo Web</h1></body></html>\n",
            ),
            (
                "services/api/server.py",
                r#"import argparse
import http.server
import json
import os

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        payload = json.dumps({
            "ok": True,
            "path": self.path,
            "monorepo_api": "{{project_slug}}",
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(payload)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("PORT", os.environ.get("WPMMCC_PORT", "18331"))),
    )
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        print(json.dumps({"ok": True, "monorepo_api": "{{project_slug}}", "port": args.port}))
        return
    host = os.environ.get("BIND_HOST", "127.0.0.1")
    http.server.HTTPServer((host, args.port), Handler).serve_forever()

if __name__ == "__main__":
    main()
"#,
            ),
            (
                "deploy/docker-compose.yml",
                r#"services:
  postgres:
    image: docker.io/library/postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: ${POSTGRES_DB:-app_main}
      POSTGRES_USER: ${POSTGRES_USER:-app_user}
      POSTGRES_PASSWORD: ${PG_PASS:?configure PG_PASS in OS Keyring}
    ports:
      - "127.0.0.1:${WPMMCC_PORT_DB:-${APP_PORT:-18332}}:5432"
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${POSTGRES_USER:-app_user} -d ${POSTGRES_DB:-app_main}"]
      interval: 5s
      timeout: 3s
      retries: 8
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-monorepo-cms-store",
        name: "门户官网 + 业务 API + Worker 商城 CMS 工作区",
        version: "1.0.0",
        profile: ProjectProfile::Monorepo,
        category: "commerce-cms",
        description: "集门户站点、商品订单 API、异步同步 Worker 与 PostgreSQL 编排于一体的复合 CMS 工作区，零 GPL 源码。",
        tags: &["monorepo", "commerce-cms", "cms", "worker", "compose", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "portal"
label = "商城门户前端"
provider = "mise"
workdir = "apps/portal"
port = 18365
start_cmd = "python3 -m http.server {{port}}"
health_url = "http://127.0.0.1:{{port}}/"

[services.runtimes]
python = "3.12"

[[services]]
id = "api"
label = "商品与订单 API"
provider = "uv"
workdir = "services/api"
port = 18366
start_cmd = "python3 store_api.py --port {{port}}"
health_url = "http://127.0.0.1:{{port}}/health"

[services.runtimes]
python = "3.12"

[[services]]
id = "worker"
label = "异步库存同步 Worker"
provider = "uv"
workdir = "services/worker"

[services.runtimes]
python = "3.12"

[[services]]
id = "db"
label = "PostgreSQL 16 容器"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18367
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "store_check",
      "label": "门户 + API + Worker 全模块离线自检",
      "description": "校验商城 CMS 多服务目录、Compose 与 API/Worker 逻辑",
      "command": "python3 scripts/check_store.py",
      "inputs": [],
      "smoke_command": "python3 scripts/check_store.py"
    }
  ]
}
"#,
        env_example: "# 商城 CMS 复合工作区环境变量模板\nAPP_ENV=production\nAPP_PORT=18365\nAPI_PORT=18366\nPOSTGRES_DB=commerce_cms\nPOSTGRES_USER=store_app\n",
        files: &[
            (
                "apps/portal/index.html",
                "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>{{project_name}} · Commerce Portal</title></head><body><h1>{{project_name}} · 商城 CMS 门户</h1></body></html>\n",
            ),
            (
                "services/api/store_api.py",
                r#"import argparse
import http.server
import json
import os

CATALOG = [
    {"sku": "SKU-001", "title": "Starter Plan", "price_cents": 0},
    {"sku": "SKU-002", "title": "Pro Addon", "price_cents": 1500},
]

class StoreHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        payload = json.dumps({
            "ok": True,
            "path": self.path,
            "catalog": CATALOG,
        }, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(payload)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--port",
        type=int,
        default=int(
            os.environ.get(
                "PORT",
                os.environ.get("WPMMCC_PORT", os.environ.get("API_PORT", "18366")),
            )
        ),
    )
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        print(json.dumps({"ok": True, "catalog_count": len(CATALOG)}, ensure_ascii=False))
        return
    host = os.environ.get("BIND_HOST", "127.0.0.1")
    http.server.HTTPServer((host, args.port), StoreHandler).serve_forever()

if __name__ == "__main__":
    main()
"#,
            ),
            (
                "services/worker/sync_worker.py",
                r#"import json

def run_once() -> dict:
    return {"ok": True, "worker": "inventory-sync", "project": "{{project_slug}}"}

if __name__ == "__main__":
    print(json.dumps(run_once(), ensure_ascii=False))
"#,
            ),
            (
                "deploy/docker-compose.yml",
                r#"services:
  postgres:
    image: docker.io/library/postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: ${POSTGRES_DB:-commerce_cms}
      POSTGRES_USER: ${POSTGRES_USER:-store_app}
      POSTGRES_PASSWORD: ${PG_PASS:?configure PG_PASS in OS Keyring}
    ports:
      - "127.0.0.1:${WPMMCC_PORT_DB:-${APP_PORT:-18367}}:5432"
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${POSTGRES_USER:-store_app} -d ${POSTGRES_DB:-commerce_cms}"]
      interval: 5s
      timeout: 5s
      retries: 5
"#,
            ),
            (
                "deploy/Caddyfile",
                ":8080 {\n\thandle /api/* {\n\t\treverse_proxy api:18366\n\t}\n\thandle {\n\t\treverse_proxy portal:18365\n\t}\n}\n",
            ),
            (
                "scripts/check_store.py",
                r#"import json
import os
import subprocess
import sys

required = [
    "apps/portal/index.html",
    "services/api/store_api.py",
    "services/worker/sync_worker.py",
    "deploy/docker-compose.yml",
    "deploy/Caddyfile",
]
for p in required:
    assert os.path.isfile(p), f"Missing {p}"

api_out = json.loads(
    subprocess.check_output([sys.executable, "services/api/store_api.py", "--check"], text=True)
)
worker_out = json.loads(
    subprocess.check_output([sys.executable, "services/worker/sync_worker.py"], text=True)
)
assert api_out["ok"] and worker_out["ok"]
print(json.dumps({
    "ok": True,
    "template": "official-monorepo-cms-store",
    "project": "{{project_slug}}",
    "catalog_count": api_out["catalog_count"],
}, ensure_ascii=False))
"#,
            ),
        ],
    },

    // -------------------------------------------------------------------------
    // App (2): flutter, tauri-desktop
    // -------------------------------------------------------------------------
    OfficialTemplateSpec {
        id: "official-app-flutter",
        name: "跨平台 App 移动/桌面客户端起步包 (Flutter)",
        version: "1.0.0",
        profile: ProjectProfile::App,
        category: "mobile-cross",
        description: "预置 flutter / fvm 与 Android Gradle / ADB 工具链探活配方，开箱支持结构自检与表单验证。",
        tags: &["app", "flutter", "android", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "app"

[[services]]
id = "app"
label = "Flutter 客户端"
provider = "flutter"
workdir = "."

[services.runtimes]
python = "3.12"

[[services]]
id = "android"
label = "Android Gradle / ADB"
provider = "gradle-android"
workdir = "android"
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "app_contract",
      "label": "App 工程结构与 Dart 入口自检",
      "description": "离线校验 pubspec.yaml 与 lib/main.dart 规范结构",
      "command": "python3 scripts/check_app.py",
      "inputs": [],
      "smoke_command": "python3 scripts/check_app.py"
    }
  ]
}
"#,
        env_example: "# Flutter / Android 客户端配置示例\nFLUTTER_ENV=development\nAPP_API_BASE=https://api.example.com\n",
        files: &[
            (
                "pubspec.yaml",
                "name: wpmmcc_starter_app\ndescription: Standard Flutter App starter created by wpmmcc-dev\nversion: 1.0.0+1\n",
            ),
            (
                "lib/main.dart",
                "void main() {\n  // {{project_name}} ({{project_slug}})\n  print('Hello {{project_slug}} App');\n}\n",
            ),
            (
                "scripts/check_app.py",
                "import json, os\nassert os.path.isfile('pubspec.yaml') and os.path.isfile('lib/main.dart')\nprint(json.dumps({'ok': True, 'profile': 'app', 'project': '{{project_slug}}'}))\n",
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-app-tauri-desktop",
        name: "Tauri 2 跨平台桌面端应用骨架",
        version: "1.0.0",
        profile: ProjectProfile::App,
        category: "desktop-app",
        description: "原生 MIT 许可 Tauri 2 + Web 前端 + Rust 命令骨架，不依赖 Rust 工具链即可离线校验工程结构。",
        tags: &["app", "desktop-app", "tauri", "rust", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "app"

[[services]]
id = "frontend"
label = "桌面前端页面"
provider = "mise"
workdir = "web"
port = 18370
start_cmd = "python3 -m http.server {{port}}"
health_url = "http://127.0.0.1:{{port}}/"

[services.runtimes]
python = "3.12"

[[services]]
id = "desktop"
label = "Tauri 2 原生宿主"
provider = "mise"
workdir = "src-tauri"
optional = true

[[services]]
id = "app-db"
label = "桌面应用本地联调 PostgreSQL 容器"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18372
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "desktop_check",
      "label": "Tauri 2 工程结构与配置离线自检",
      "description": "校验 tauri.conf.json、Cargo.toml、main.rs 与前端入口",
      "command": "python3 scripts/check_desktop.py",
      "inputs": [],
      "smoke_command": "python3 scripts/check_desktop.py"
    }
  ]
}
"#,
        env_example: "# Tauri 2 桌面端环境变量模板\nAPP_ENV=development\nAPP_PORT=18370\n",
        files: &[
            (
                "web/index.html",
                "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>{{project_name}}</title></head><body><h1>{{project_name}} · Tauri 2 Desktop</h1></body></html>\n",
            ),
            (
                "src-tauri/tauri.conf.json",
                r#"{
  "$schema": "https://schema.tauri.app/config/2",
  "productName": "{{project_name}}",
  "version": "0.1.0",
  "identifier": "dev.wpmmcc.{{project_slug}}",
  "app": {
    "windows": [
      {
        "title": "{{project_name}}",
        "width": 1024,
        "height": 720
      }
    ]
  }
}
"#,
            ),
            (
                "src-tauri/Cargo.toml",
                "[package]\nname = \"{{project_slug}}\"\nversion = \"0.1.0\"\nedition = \"2021\"\nlicense = \"MIT\"\n\n[dependencies]\ntauri = \"2\"\n",
            ),
            (
                "src-tauri/src/main.rs",
                "// {{project_name}} Tauri 2 starter entrypoint (MIT)\nfn main() {\n    println!(\"{{project_slug}} desktop shell ready\");\n}\n",
            ),
            (
                "scripts/check_desktop.py",
                r#"import json
import os

required = [
    "web/index.html",
    "src-tauri/tauri.conf.json",
    "src-tauri/Cargo.toml",
    "src-tauri/src/main.rs",
]
for p in required:
    assert os.path.isfile(p), f"Missing {p}"

with open("src-tauri/tauri.conf.json", "r", encoding="utf-8") as fh:
    conf = json.load(fh)
assert conf["version"] == "0.1.0"

print(json.dumps({
    "ok": True,
    "template": "official-app-tauri-desktop",
    "project": "{{project_slug}}",
    "product": conf["productName"],
}, ensure_ascii=False))
"#,
            ),
            (
                "deploy/docker-compose.yml",
                r#"services:
  postgres:
    image: docker.io/library/postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: ${POSTGRES_DB:-tauri_local}
      POSTGRES_USER: ${POSTGRES_USER:-app_user}
      POSTGRES_PASSWORD: ${PG_PASS:?configure PG_PASS in OS Keyring}
    ports:
      - "127.0.0.1:${WPMMCC_PORT_APP_DB:-${APP_PORT:-18372}}:5432"
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${POSTGRES_USER:-app_user} -d ${POSTGRES_DB:-tauri_local}"]
      interval: 5s
      timeout: 3s
      retries: 8
"#,
            ),
        ],
    },

    // -------------------------------------------------------------------------
    // Hardware (2): pio, iot-telemetry
    // -------------------------------------------------------------------------
    OfficialTemplateSpec {
        id: "official-hardware-pio",
        name: "嵌入式固件与串口硬件开发起步包 (PlatformIO)",
        version: "1.0.0",
        profile: ProjectProfile::Hardware,
        category: "embedded-esp32",
        description: "预置 PlatformIO / Arduino CLI 配方与串口硬件自检脚本，支持串口设备扫描与尾部日志采集。",
        tags: &["hardware", "platformio", "serial", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "hardware"

[[services]]
id = "firmware"
label = "PlatformIO 固件工程"
provider = "platformio"
workdir = "."

[services.runtimes]
python = "3.12"

[[services]]
id = "arduino"
label = "Arduino CLI 工具链"
provider = "arduino-cli"
workdir = "."
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "firmware_check",
      "label": "固件工程与引脚清单自检",
      "description": "无需物理开发板即可检验 platformio.ini 与固件入口结构",
      "command": "python3 scripts/check_fw.py",
      "inputs": [],
      "smoke_command": "python3 scripts/check_fw.py"
    }
  ]
}
"#,
        env_example: "# 嵌入式硬件环境变量示例\nPIO_BOARD=esp32dev\nSERIAL_BAUD=115200\n",
        files: &[
            (
                "platformio.ini",
                "[env:esp32dev]\nplatform = espressif32\nboard = esp32dev\nframework = arduino\nmonitor_speed = 115200\n",
            ),
            (
                "src/main.cpp",
                "// {{project_name}} firmware entrypoint\nvoid setup() {}\nvoid loop() {}\n",
            ),
            (
                "scripts/check_fw.py",
                "import json, os\nassert os.path.isfile('platformio.ini') and os.path.isfile('src/main.cpp')\nprint(json.dumps({'ok': True, 'profile': 'hardware', 'project': '{{project_slug}}'}))\n",
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-hardware-iot-telemetry",
        name: "IoT 串口遥测解析与边缘网关记录器",
        version: "1.0.0",
        profile: ProjectProfile::Hardware,
        category: "iot-logger",
        description: "配套传感器串口帧定义与 Python 边缘网关解析器，无需物理开发板即可离线回放验证遥测数据包。",
        tags: &["hardware", "iot-logger", "serial", "telemetry", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "hardware"

[[services]]
id = "gateway"
label = "边缘遥测解析网关"
provider = "uv"
workdir = "gateway"

[services.runtimes]
python = "3.12"

[[services]]
id = "firmware"
label = "传感器固件配置"
provider = "platformio"
workdir = "firmware"
optional = true

[[services]]
id = "mqtt-broker"
label = "Mosquitto IoT MQTT 消息代理容器"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18385
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "telemetry_check",
      "label": "IoT 串口遥测帧解析离线自检",
      "description": "回放验证串口传感器数据帧校验与指标聚合逻辑",
      "command": "python3 gateway/parser.py --check",
      "inputs": [],
      "smoke_command": "python3 gateway/parser.py --check"
    }
  ]
}
"#,
        env_example: "# IoT 遥测网关环境变量模板\nAPP_ENV=production\nSERIAL_BAUD=115200\nSAMPLE_RATE_HZ=10\n",
        files: &[
            (
                "firmware/platformio.ini",
                "[env:esp32s3]\nplatform = espressif32\nboard = esp32-s3-devkitc-1\nframework = arduino\nmonitor_speed = 115200\n",
            ),
            (
                "gateway/parser.py",
                r#"import argparse
import json
import os

SAMPLE_FRAMES = [
    "node=edge-01,temp_c=24.6,humidity=51.2,mv=3295",
    "node=edge-02,temp_c=25.1,humidity=49.8,mv=3301",
]

def parse_frame(raw: str) -> dict:
    fields = {}
    for pair in raw.strip().split(","):
        if "=" not in pair:
            continue
        k, v = pair.split("=", 1)
        fields[k.strip()] = v.strip()
    return {
        "node": fields["node"],
        "temp_c": float(fields["temp_c"]),
        "humidity": float(fields["humidity"]),
        "mv": int(fields["mv"]),
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    assert os.path.isfile("firmware/platformio.ini"), "firmware/platformio.ini missing"
    parsed = [parse_frame(f) for f in SAMPLE_FRAMES]
    if args.check:
        print(json.dumps({
            "ok": True,
            "template": "official-hardware-iot-telemetry",
            "project": "{{project_slug}}",
            "frames_parsed": len(parsed),
            "nodes": [p["node"] for p in parsed],
        }, ensure_ascii=False))
        return
    print(json.dumps(parsed, ensure_ascii=False))

if __name__ == "__main__":
    main()
"#,
            ),
            (
                "deploy/mosquitto.conf",
                "listener 1883\nallow_anonymous true\n",
            ),
            (
                "deploy/docker-compose.yml",
                r#"services:
  mosquitto:
    image: docker.io/library/eclipse-mosquitto:2
    restart: unless-stopped
    ports:
      - "127.0.0.1:${WPMMCC_PORT_MQTT_BROKER:-${APP_PORT:-18385}}:1883"
    volumes:
      - ./mosquitto.conf:/mosquitto/config/mosquitto.conf:ro
    healthcheck:
      test: ["CMD", "mosquitto_sub", "-p", "1883", "-t", "$$SYS/broker/version", "-C", "1", "-W", "3"]
      interval: 5s
      timeout: 4s
      retries: 5
"#,
            ),
        ],
    },
];

/// List all built-in official free starter templates (100% login-free).
pub fn list_official_templates() -> Vec<OfficialTemplateSummary> {
    iter_official_templates()
        .map(|spec| OfficialTemplateSummary {
            template_id: spec.id.to_string(),
            name: spec.name.to_string(),
            version: spec.version.to_string(),
            profile: spec.profile,
            primary_category: wpmmcc_protocol::infer_primary_category(spec.category).to_string(),
            category: spec.category.to_string(),
            description: spec.description.to_string(),
            tags: spec.tags.iter().map(|s| (*s).to_string()).collect(),
            requires_login: false,
        })
        .collect()
}

/// Instantiate an official free template into `dest_dir` via a genuine `.tplpkg` archive
/// so `.template-lock.json` is recorded for future living upgrades.
pub fn instantiate_official_template(
    template_id: &str,
    dest_dir: &Path,
    project_name: &str,
) -> Result<TemplateImportReport, PmError> {
    instantiate_official_template_with_options(template_id, dest_dir, project_name, false)
}

/// Instantiate an official free template into `dest_dir` with explicit non-empty directory overwrite control.
pub fn instantiate_official_template_with_options(
    template_id: &str,
    dest_dir: &Path,
    project_name: &str,
    allow_overwrite: bool,
) -> Result<TemplateImportReport, PmError> {
    let spec = iter_official_templates()
        .find(|s| s.id == template_id.trim())
        .ok_or_else(|| PmError::NotFound(format!("未找到官方免费模板: {template_id}")))?;

    let temp_root = std::env::temp_dir().join(format!(
        "wpmmcc-official-tpl-{}",
        Uuid::new_v4().simple()
    ));
    let stage_dir = temp_root.join("stage");
    let pkg_path = temp_root.join(format!("{}.tplpkg", spec.id));
    fs::create_dir_all(&stage_dir)?;

    let res = stage_and_import(
        spec,
        &stage_dir,
        &pkg_path,
        dest_dir,
        project_name,
        allow_overwrite,
    );
    let _ = fs::remove_dir_all(&temp_root);
    res
}

fn stage_and_import(
    spec: &OfficialTemplateSpec,
    stage_dir: &Path,
    pkg_path: &Path,
    dest_dir: &Path,
    project_name: &str,
    allow_overwrite: bool,
) -> Result<TemplateImportReport, PmError> {
    let clean_name = if project_name.trim().is_empty() {
        spec.name
    } else {
        project_name.trim()
    };

    for sub in [
        "specs",
        "standards",
        "board",
        "issues",
        "decisions",
        "knowledge",
        "docs",
        ".agents/skills/wpmmcc-workflow",
    ] {
        fs::create_dir_all(stage_dir.join(sub))?;
    }

    let seed = WpmmccProject {
        schema_version: "1.0".to_string(),
        project_id: format!("proj_{}", Uuid::new_v4().simple()),
        slug: "{{project_slug}}".to_string(),
        name: "{{project_name}}".to_string(),
        profile: spec.profile,
        mode: ProjectMode::DevLocal,
        governance_level: "soft_advisory".to_string(),
        created_at: Utc::now().to_rfc3339(),
        spec_frozen: false,
        code_baseline: None,
    };
    atomic_write_json(&stage_dir.join("wpmmcc.json"), &seed)?;
    atomic_write_bytes(&stage_dir.join("workspace.toml"), spec.workspace_toml.as_bytes())?;
    atomic_write_bytes(&stage_dir.join("run.json"), spec.run_json.as_bytes())?;
    atomic_write_bytes(&stage_dir.join(".env.prod.example"), spec.env_example.as_bytes())?;
    atomic_write_bytes(
        &stage_dir.join(".syncignore"),
        b".env\n.env.*\n!.env.prod.example\nnode_modules/\ntarget/\n.venv/\n__pycache__/\nreleases/\n",
    )?;
    let source_note = format!("官方免费模板 `{}` (v{}, `{}`)", spec.id, spec.version, spec.category);
    atomic_write_bytes(
        &stage_dir.join("specs/charter.md"),
        render_charter_md("{{project_name}}", spec.profile, Some(&source_note)).as_bytes(),
    )?;
    atomic_write_bytes(
        &stage_dir.join("standards/constitution.md"),
        render_constitution_md("{{project_name}}", spec.profile).as_bytes(),
    )?;
    atomic_write_bytes(
        &stage_dir.join("AGENTS.md"),
        render_agents_md(
            "{{project_name}}",
            spec.profile,
            Some(&format!("本项目基于{source_note}创建")),
        )
        .as_bytes(),
    )?;
    atomic_write_bytes(
        &stage_dir.join(".agents/skills/wpmmcc-workflow/SKILL.md"),
        render_default_skill_md().as_bytes(),
    )?;

    for (rel, body) in spec.files {
        atomic_write_bytes(&stage_dir.join(rel), body.as_bytes())?;
    }

    let pack_opts = crate::template::TemplatePackOptions {
        primary_category: Some(wpmmcc_protocol::infer_primary_category(spec.category).to_string()),
        category: Some(spec.category.to_string()),
        ..Default::default()
    };
    crate::template::pack_template_with_options(
        stage_dir,
        pkg_path,
        spec.id,
        spec.name,
        spec.version,
        spec.description,
        None,
        &pack_opts,
    )?;
    let imp_opts = crate::template::TemplateImportOptions {
        overwrite: allow_overwrite,
        require_signature: false,
        wizard_answers: std::collections::BTreeMap::new(),
        origin_kind: Some("official_builtin".to_string()),
        logical_source: Some(format!("builtin://official/{}@{}", spec.id, spec.version)),
        primary_category: Some(wpmmcc_protocol::infer_primary_category(spec.category).to_string()),
        category: Some(spec.category.to_string()),
        // Official builtin packs are trusted on instantiate; keep hooks in place.
        quarantine_auto_run_hooks: false,
        ..Default::default()
    };
    crate::template::import_template_with_wizard(pkg_path, dest_dir, clean_name, &[], &imp_opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_six_profiles_have_podman_compose_service_and_45_templates_preserved() {
        assert_eq!(list_official_templates().len(), 45);
        assert_eq!(official_template_count(), 45);
        assert_eq!(OFFICIAL_TEMPLATES.len(), 15);
        assert_eq!(OFFICIAL_TEMPLATES_BATCH2.len(), 30);

        let all_profiles = [
            ProjectProfile::Web,
            ProjectProfile::Script,
            ProjectProfile::AiLlm,
            ProjectProfile::Monorepo,
            ProjectProfile::App,
            ProjectProfile::Hardware,
        ];

        let root = std::env::temp_dir().join(format!(
            "wpmmcc-official-compose-check-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).unwrap();

        for profile in all_profiles {
            let matching_specs: Vec<&OfficialTemplateSpec> = iter_official_templates()
                .filter(|s| s.profile == profile)
                .collect();
            assert!(
                matching_specs.len() >= 5,
                "profile {:?} expected >=5 templates, got {}",
                profile,
                matching_specs.len()
            );

            let mut found_compose = false;
            for spec in &matching_specs {
                let dest = root.join(spec.id);
                let _ = instantiate_official_template(spec.id, &dest, "Compose Check").unwrap_or_else(|e| panic!("instantiate {} failed: {e}", spec.id));
                let recipe = wpmmcc_env_providers::load_workspace_recipe(&dest).unwrap();
                assert_eq!(recipe.profile, profile);
                let has_compose_svc = recipe.services.iter().any(|svc| {
                    svc.provider == "podman-compose"
                        && svc.compose_file.as_deref() == Some("deploy/docker-compose.yml")
                });
                if has_compose_svc {
                    assert!(
                        dest.join("deploy/docker-compose.yml").is_file(),
                        "missing deploy/docker-compose.yml for {}",
                        spec.id
                    );
                    found_compose = true;
                }
            }
            assert!(
                found_compose,
                "profile {:?} lacks a template with podman-compose + deploy/docker-compose.yml",
                profile
            );
        }

        // Verify headless-cms and iot-telemetry specifics
        let headless_dir = root.join("official-web-headless-cms");
        assert!(headless_dir.join("extensions/.gitkeep").is_file());
        let headless_recipe = wpmmcc_env_providers::load_workspace_recipe(&headless_dir).unwrap();
        let headless_cms = headless_recipe
            .services
            .iter()
            .find(|s| s.id == "cms")
            .unwrap();
        assert_eq!(
            headless_cms.health_url.as_deref(),
            Some("http://127.0.0.1:{{port}}/server/health")
        );

        let iot_dir = root.join("official-hardware-iot-telemetry");
        assert!(iot_dir.join("deploy/mosquitto.conf").is_file());
        let iot_compose = fs::read_to_string(iot_dir.join("deploy/docker-compose.yml")).unwrap();
        assert!(iot_compose.contains("$$SYS/broker/version"));

        // Batch-2 smoke: Ghost compose exists after instantiate
        let ghost_dir = root.join("official-web-ghost-cms");
        assert!(ghost_dir.join("deploy/docker-compose.yml").is_file());
        assert!(ghost_dir.join("scripts/check_stack.py").is_file());

        // ISS-19 & ISS-21: verify dynamic port placeholders & Python runtime declarations across all templates
        for spec in iter_official_templates() {
            let dest = root.join(spec.id);
            let recipe = wpmmcc_env_providers::load_workspace_recipe(&dest).unwrap();
            for svc in &recipe.services {
                if let Some(cmd) = &svc.start_cmd {
                    assert!(
                        cmd.contains("{{port}}"),
                        "template {} service {} start_cmd lacks {{{{port}}}}: {}",
                        spec.id,
                        svc.id,
                        cmd
                    );
                    if cmd.contains("python3") {
                        assert!(
                            svc.runtimes.contains_key("python"),
                            "template {} service {} runs python3 without [services.runtimes].python",
                            spec.id,
                            svc.id
                        );
                    }
                }
                if let Some(url) = &svc.health_url {
                    assert!(
                        url.contains("{{port"),
                        "template {} service {} health_url lacks dynamic port placeholder: {}",
                        spec.id,
                        svc.id,
                        url
                    );
                }
                if svc.provider == "uv" {
                    assert!(
                        svc.runtimes.contains_key("python"),
                        "template {} uv service {} missing [services.runtimes].python",
                        spec.id,
                        svc.id
                    );
                }
            }
            assert!(
                recipe
                    .services
                    .iter()
                    .any(|s| s.runtimes.contains_key("python")),
                "T7: template {} must declare [services.runtimes].python on at least one service",
                spec.id
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn batch2_templates_satisfy_container_project_api_contract() {
        // Template ↔ container ↔ project calling contract:
        // every batch-2 template must expose podman-compose + dynamic health_url + offline check.
        for spec in OFFICIAL_TEMPLATES_BATCH2 {
            assert!(
                spec.workspace_toml.contains("provider = \"podman-compose\""),
                "{} missing podman-compose provider",
                spec.id
            );
            assert!(
                spec.workspace_toml
                    .contains("compose_file = \"deploy/docker-compose.yml\""),
                "{} missing compose_file contract",
                spec.id
            );
            assert!(
                spec.workspace_toml.contains("health_url")
                    && spec.workspace_toml.contains("{{port"),
                "{} health_url must use dynamic port placeholder",
                spec.id
            );
            assert!(
                spec.files
                    .iter()
                    .any(|(path, _)| *path == "deploy/docker-compose.yml"),
                "{} missing deploy/docker-compose.yml",
                spec.id
            );
            assert!(
                spec.files
                    .iter()
                    .any(|(path, _)| *path == "scripts/check_stack.py"),
                "{} missing offline scripts/check_stack.py",
                spec.id
            );
            assert!(
                !spec.workspace_toml.contains("postgres://")
                    && !spec.workspace_toml.contains("postgresql://"),
                "{} must not embed DB URIs in workspace.toml",
                spec.id
            );
            let compose = spec
                .files
                .iter()
                .find(|(path, _)| *path == "deploy/docker-compose.yml")
                .map(|(_, body)| *body)
                .unwrap_or("");
            assert!(
                !compose.contains("postgres://") && !compose.contains("postgresql://"),
                "{} compose must not embed user:password@ DB URIs (secret firewall)",
                spec.id
            );
            assert!(
                !compose.contains("/home/"),
                "{} compose must not contain /home/ paths (secret firewall)",
                spec.id
            );
        }
    }

    #[test]
    fn t2_t8_d2_d3_official_template_content_and_overwrite_guard() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-official-d2d3-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).unwrap();

        // D3: official-web-vite-api
        let vite_dir = root.join("vite");
        fs::create_dir_all(&vite_dir).unwrap(); // existing empty dir MUST work
        let rep = instantiate_official_template("official-web-vite-api", &vite_dir, "我的全栈站点")
            .unwrap();
        let html = fs::read_to_string(vite_dir.join("web/index.html")).unwrap();
        assert!(html.contains("window.location.port === '18310'"));
        assert!(html.contains(": ''"));
        let py = fs::read_to_string(vite_dir.join("api/server.py")).unwrap();
        assert!(py.contains("text/html; charset=utf-8"));
        assert!(py.contains("web") && py.contains("index.html"));

        // T8: enriched beginner charter & constitution
        let charter = fs::read_to_string(vite_dir.join("specs/charter.md")).unwrap();
        assert!(charter.contains("## 目标用户"));
        assert!(charter.contains("## 核心功能清单"));
        assert!(charter.contains("## 明确不做范围"));
        assert!(charter.contains("## 白话验收标准"));
        let constitution = fs::read_to_string(vite_dir.join("standards/constitution.md")).unwrap();
        assert!(constitution.contains("## 核心数据字段"));
        assert!(constitution.contains("## 角色权限边界"));
        assert!(constitution.contains("## 页面与交互规范"));
        assert!(constitution.contains("## 安全红线"));

        // T2: instantiating into non-empty dir without overwrite MUST fail; with overwrite preserves project_id
        let err = instantiate_official_template("official-web-vite-api", &vite_dir, "覆盖测试")
            .unwrap_err();
        assert!(matches!(err, PmError::InvalidParam(_)));
        let over = instantiate_official_template_with_options(
            "official-web-vite-api",
            &vite_dir,
            "覆盖测试",
            true,
        )
        .unwrap();
        assert_eq!(over.project.project_id, rep.project.project_id);

        // D2: official-web-wordpress-cms env_example has WP_DB_PASS= and WP_DB_ROOT_PASS= placeholders
        let wp_dir = root.join("wp");
        instantiate_official_template("official-web-wordpress-cms", &wp_dir, "企业官网").unwrap();
        let env_ex = fs::read_to_string(wp_dir.join(".env.prod.example")).unwrap();
        assert!(env_ex.contains("WP_DB_PASS="));
        assert!(env_ex.contains("WP_DB_ROOT_PASS="));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn all_45_official_templates_pass_pack_preview_validate_instantiate_and_category_mapping() {
        let summaries = list_official_templates();
        assert_eq!(summaries.len(), 45);
        for item in &summaries {
            let group = wpmmcc_protocol::TEMPLATE_CATEGORY_TAXONOMY
                .iter()
                .find(|g| g.id == item.primary_category)
                .unwrap_or_else(|| {
                    panic!(
                        "template {} primary_category `{}` missing from taxonomy",
                        item.template_id, item.primary_category
                    )
                });
            assert_ne!(
                item.primary_category, "general",
                "template {} fell back to general primary_category (leaf={})",
                item.template_id, item.category
            );
            assert!(
                group.subcategories.iter().any(|s| s.id == item.category),
                "template {} leaf `{}` not found under primary `{}`",
                item.template_id,
                item.category,
                item.primary_category
            );
        }

        let root = std::env::temp_dir().join(format!(
            "wpmmcc-official-validate-45-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).unwrap();
        let answers = std::collections::BTreeMap::new();

        for spec in iter_official_templates() {
            let proj_dir = root.join("inst").join(spec.id);
            let pkg_path = root.join("pkgs").join(format!("{}.tplpkg", spec.id));
            instantiate_official_template(spec.id, &proj_dir, spec.name)
                .unwrap_or_else(|e| panic!("instantiate {} failed: {e}", spec.id));

            let lock = crate::template::read_template_lock_summary(&proj_dir)
                .unwrap_or_else(|| panic!("missing .template-lock.json for {}", spec.id));
            let expected_primary = wpmmcc_protocol::infer_primary_category(spec.category);
            assert_eq!(lock.primary_category.as_deref(), Some(expected_primary));
            assert_eq!(lock.category.as_deref(), Some(spec.category));

            let pack_opts = crate::template::TemplatePackOptions {
                primary_category: Some(expected_primary.to_string()),
                category: Some(spec.category.to_string()),
                ..Default::default()
            };
            crate::template::pack_template_with_options(
                &proj_dir,
                &pkg_path,
                spec.id,
                spec.name,
                spec.version,
                spec.description,
                None,
                &pack_opts,
            )
            .unwrap_or_else(|e| panic!("repack {} failed: {e}", spec.id));

            let preview = crate::template::preview_template(&pkg_path)
                .unwrap_or_else(|e| panic!("preview {} failed: {e}", spec.id));
            assert!(
                preview.safe_to_import,
                "preview safe_to_import=false for {} (warnings={:?})",
                spec.id, preview.safety_warnings
            );
            assert!(preview.recipe_valid, "preview recipe_valid=false for {}", spec.id);
            assert!(
                !preview
                    .safety_warnings
                    .iter()
                    .any(|w| w.contains("浮动镜像标签")),
                "floating image tag warning on {}: {:?}",
                spec.id,
                preview.safety_warnings
            );

            let report = crate::template::validate_template(
                &pkg_path,
                wpmmcc_protocol::TemplateValidationLevel::Instantiate,
                &answers,
            )
            .unwrap_or_else(|e| panic!("validate_template {} failed: {e}", spec.id));
            assert!(
                report.passed && report.errors.is_empty(),
                "validate_template failed for {}: {:?}",
                spec.id,
                report.errors
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn official_templates_and_capability_catalog_keep_pinned_tags_and_ssot_alignment() {
        let catalog = wpmmcc_runtime_mgr::load_capability_catalog(None)
            .expect("embedded capability catalog must parse");
        let mut by_repo: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for cap in &catalog.capabilities {
            let repo = cap
                .image
                .rsplit_once(':')
                .map(|(r, _)| r.to_string())
                .unwrap_or_else(|| cap.image.clone());
            by_repo.entry(repo).or_default().push(cap.image.clone());
            assert!(
                !cap.profile_affinity.is_empty(),
                "capability `{}` must declare profile_affinity",
                cap.capability_id
            );
        }

        let mut inspected_images = 0usize;
        for spec in iter_official_templates() {
            for (rel_path, content) in spec.files {
                if !rel_path.ends_with("docker-compose.yml")
                    && !rel_path.ends_with("compose.yml")
                {
                    continue;
                }
                for line in content.lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("image:") {
                        let raw_img = rest
                            .split('#')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .trim_matches('"')
                            .trim_matches('\'');
                        if raw_img.is_empty() || raw_img.contains("${") {
                            continue;
                        }
                        inspected_images += 1;
                        assert!(
                            !raw_img.ends_with(":latest") && raw_img.rsplit('/').next().unwrap_or(raw_img).contains(':'),
                            "official template `{}` declares floating/unpinned image `{raw_img}`",
                            spec.id
                        );
                        let repo = raw_img
                            .rsplit_once(':')
                            .map(|(r, _)| r.to_string())
                            .unwrap_or_else(|| raw_img.to_string());
                        if let Some(catalog_imgs) = by_repo.get(&repo) {
                            assert!(
                                catalog_imgs.iter().any(|ci| ci == raw_img),
                                "SSOT drift in template `{}`: image `{raw_img}` differs from capability-catalog {:?}",
                                spec.id,
                                catalog_imgs
                            );
                        }
                    }
                }
            }
        }
        assert!(inspected_images >= 40, "expected >= 40 official template images checked");
    }
}
