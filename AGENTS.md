# AGENTS.md（whoami）

跨仓库契约以 `Felix2yu/.github` 为准，尤其是 `docs/api-contract.md`、`docs/makefile.md`、
`docs/build-script.md`。

## 项目概览

whoami 是零依赖的 Go 单进程服务：访客打开页面或经 `/api/whoami` 获取自身 IP、系统、
架构、浏览器以及「是否信创终端」判定。Go 1.27（标准库 `net/http`，无第三方依赖），
前端由服务端渲染并内嵌。

## 目录

- `cmd/whoami/`：唯一 main 包与 flag 解析
- `internal/whoami/`：请求信号采集、匹配规则与判定引擎
- `internal/web/`：页面模板与静态资源
- `examples/`、`ip.example.csv`、`ip.csv`：IP 归属 / 示例数据
- `scripts/`：辅助脚本

## 命令

```bash
make build   # 构建二进制
make dev     # 开发运行
make test    # 运行测试
go test ./... -race
go test ./internal/whoami -fuzz=FuzzMatcher -fuzztime=30s
make lint    # vet / 静态检查
make fmt     # gofmt
make docker  # 构建镜像
```

## HTTP 与配置约定

- `GET /api/whoami` 返回纯服务端信号结论，`POST /api/whoami` 接收浏览器端回报并合并；
  必须保留免鉴权 `GET /healthz`。
- 5xx 不回传内部错误细节；未知 / 无法判定时保持「未知」四态语义，不硬给否定结论。
- 环境变量统一 `WHOAMI_` 前缀：flag 与环境变量一一对应（`WHOAMI_ADDR`、
  `WHOAMI_TRUSTED_PROXIES`、`WHOAMI_IP_DICT`、`WHOAMI_FRAME_ANCESTORS`、`WHOAMI_LOG_DIR` 等）。
- 默认不外呼第三方 IP 归属接口，启用 `WHOAMI_IP_GEO_ENDPOINT` 才发送访客 IP。

## 改动后自查

1. `gofmt -l ./cmd ./internal` 无输出
2. `go vet ./...`
3. `go test ./...`
4. 涉及判定规则时补充表驱动测试，必要时跑 fuzz 与 `-race`

## 不要做

- 不要把判定逻辑复制到前端；判定只保留服务端一套。
- 不要默认开启会外传访客 IP 的 geo 查询。
- 不要改动既有四态语义或把未知判成「不是」。
