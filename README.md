# poc - Webpack Extract CLI

一个命令行工具，用于自动化提取 Webpack 打包的 JS 文件、分析敏感信息并下载源码。

灵感来源于 [Webpack_extract](https://github.com/xz-zone/Webpack_extract) Chrome 扩展，使用 Go 重写为独立 CLI 工具。

## 功能

- **Webpack chunk 提取** — 自动检测 chunk 映射模式，构造并获取所有 chunk JS
- **敏感信息分析** — 32 条内置规则（JWT、密码、AK/SK、内网 IP、邮箱、JDBC 等）
- **JS 文件下载** — 按 hostname 组织保存到本地目录
- **JSON 报告** — 结构化报告输出
- **彩色终端输出** — 按规则组分类显示匹配结果

## 安装

```bash
go install github.com/lzphaha1234/poc@latest
```

或手动编译：

```bash
git clone https://github.com/lzphaha1234/poc.git
cd poc
go build -ldflags="-s -w" -o poc .
```

跨平台编译：

```bash
GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o poc-linux .
GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o poc.exe .
GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -o poc-darwin .
```

## 使用方法

```bash
# 基本用法：从文件读取 URL 列表
./poc urls.txt

# 跳过 TLS 验证
./poc -k urls.txt

# 自定义并发数和输出目录
./poc -k -w 20 -o ./results urls.txt

# 通过代理
./poc -k -proxy socks5://127.0.0.1:1080 urls.txt
```

### 参数

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `-o` | `./output` | 输出目录 |
| `-w` | `10` | 并发 worker 数 |
| `-t` | `30` | HTTP 超时（秒） |
| `-d` | `100` | 请求间隔（毫秒） |
| `-ua` | Chrome UA | 自定义 User-Agent |
| `-proxy` | - | HTTP/SOCKS5 代理地址 |
| `-k` | `false` | 跳过 TLS 证书验证 |
| `-v` | `false` | 详细输出 |

### URL 文件格式

```
# 注释行会被忽略
https://example.com
https://target.com/app
target2.com
```

## 输出

```
output/
├── report.json              # 完整 JSON 报告
├── example.com/
│   ├── static/js/main.abc.js
│   ├── static/js/chunk-1.js
│   └── ...
└── target.com/
    └── ...
```

## 内置分析规则

| 规则组 | 规则示例 |
|--------|---------|
| Fingerprint | Shiro, JWT, Swagger UI, Druid, Vite DevMode |
| Maybe Vulnerability | Java 反序列化, 调试参数, 文件上传表单 |
| Basic Information | 邮箱, 身份证号, 手机号, 内网 IP, MAC 地址 |
| Sensitive Information | 云密钥, 密码字段, JDBC 连接, Authorization Header |
| Other | Linkfinder URL, Source Map, 路由跳转 |

## 免责声明

本工具仅供安全研究和授权测试使用。使用者需确保已获得目标系统的合法授权。
