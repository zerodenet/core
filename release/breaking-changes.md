# 控制面兼容性与破坏性变更

### Unreleased · 共享测速（`zero.api.v2` / `zero.event.v2`）

IPC 与 gRPC 的 Command 使用同一份代理实例状态。先查询 `capabilities.features` 中的 `shared_probes_v1`。以下新增命令要求 Admin，参数放在 `params` 中。

| method | 参数 | 结果 |
| --- | --- | --- |
| `probes.run` | `target_tags` 为 1 到 1024 个目标，建议传唯一 `operation_id`（最多 128 字节），可选 `url` 和 `timeout_ms`（1 到 600000，默认 600000） | 等待批次结束，返回 `operation_id`、`core_instance_id`、`network_generation`、`total`、`completed`、`failed`、`status` 和 `completed_at_unix_ms`。总数按实际路径去重，包含可能需要补测的当前出口。 |
| `probes.snapshot` | 可选 `target_tags`（最多 1024 个，`history=true` 时最多 32 个）、`url`、`history`、`operation_id` | 返回 `targets`、`operations`、`decisions`、实例和代际、`version`。操作 ID 只过滤任务，省略目标时仍可查询任务和决策。 |
| `probes.cancel` | `operation_id` | 仅取消对应的共享任务。以原操作的终态为准，未执行的目标不记失败。 |

例如，客户端发起 `{"method":"probes.run","params":{"operation_id":"click-42","target_tags":["a","b"]}}`，用相同目标和测速条件读取快照。显式 URL 优先，省略时取内核运行配置的默认 URL。使用 HTTP HEAD，只有 URL 和实际路径相同的样本可用于对应组。客户端收到以下事件后可合并刷新。

- `probe.changed` 携带 `target_tag` 和 `sample`。按实例、配置、网络代际与样本 `version` 去重。事件不公开测速 URL，存在多种测速条件时按所需 URL 重读快照。
- `probe.progress` 按操作 ID 更新计数。状态包括 `running`、`completed`、`partial_failure`、`failed`、`timed_out`、`cancelled`、`superseded`。
- `policy.evaluated` 对应单个策略组的决策，含 `policy_tag`、`previous_selected`、`selected`、`best_candidate`、比较延迟、`tolerance_ms`、`switched`、`reason`、`excluded` 和决策时间。仅 `policy.probe.completed` 是旧整组测速回执。

列表、卡片和历史弹窗按 `actual_target` 关联同一条记录。使用 `latest.completed_at_unix_ms` 展示测量时间，`latest.outcome` 区分 `success`、`failed`、`inconclusive`。本地环境异常保留 `last_success` 的原始时间。每个路径与 URL 保存最近 20 次尝试，实例最多保留 2048 个组合。漏事件或重连时重读快照，重启、重载或网络代际切换后丢弃旧选路依据。

业务连接触发出口冷却时，URLTest 优先选择其他可用成员。全部成员都在冷却时保留已配置的出口，避免流量意外直连。冷却到期后，并发选路均可再次选择该出口。针对特定目的地的被动中继健康检查仍只允许一条半开连接。`probes.run` 成功会记录延迟并触发重选，无法解除业务冷却。要主动检查出口是否恢复，可用 `policies.probe` 执行整组探测，成功收到有效响应后恢复对应出口的连接资格。

旧内核缺少该能力时，`diagnostics.probe_outbound` 仍仅供只读诊断，客户端不能据此提示已重选。`policies.probe` 继续显式刷新整组。Rust 调用方若穷举 `CommandRequest` 或 `UrlTestSelectionReason`，需要处理新增命令与 `AwaitingCurrent`。

### Unreleased · 本地健康探测

`zero health --json --socket PATH` 通过现有 IPC 查询正在运行的实例，标准输出只包含 `result.health` 对象。命令省略 `--json` 时输出相同。原有 `status` 输出和 `maintenance.notify.v1` 保持兼容。

- 退出码 `0` 表示实例返回 `healthy=true`，`1` 表示实例返回 `healthy=false`。两种情况均输出健康快照。
- 连接失败、查询被拒绝、IPC 请求超过 5 秒，或响应缺少布尔型 `healthy` 时，退出码为 `2`，错误写到标准错误。
- 制品切换的调用方应独立核对 `core_instance_id`、`engine_build_id` 和 `binary_sha256`。摘要在启动时采集，Linux 读取 `/proc/self/exe`。字段缺失时无法确认制品身份。配置文件摘要与运行实例的制品摘要各有独立含义。

### Unreleased (`zero.api.v2` / `zero.event.v2`): 移除 `config_revision` 与 `intent_revision`、新增 `version` 字段并统一 Endpoint 退休确认

本次内核架构整改完成了以下破坏性与行为变更，控制面契约标识由 `zero.api.v1` / `zero.event.v1`（`CONTROL_API_VERSION = 1`）升级为 `zero.api.v2` / `zero.event.v2`（`CONTROL_API_VERSION = 2`，`minimum_supported = 2`）。配置文件格式 `schema_version` 保持为 `1`（省略时默认 `1`，不支持的版本在启动及重载校验阶段显式拒绝）；HTTP `/api/v1/*` 路径与 gRPC Protobuf 包名 `zero.api.v1` 保持不变。

#### 1. 完整移除 `config_revision` 与 `intent_revision`（破坏性）

- **Rust SDK 与内部类型**：删除 `zero_core::ConfigRevision`、`Engine::config_revision()`、`Proxy::config_revision()` 及全部快照/事件/查询/命令类型中的 `config_revision`、`expected_config_revision`、`intent_revision`、`expected_intent_revision` 字段（包括 `RuntimeSnapshot`、`HealthSnapshot`、`EndpointSnapshot`、`EndpointDetailsSnapshot`、`TrafficSnapshot`、`TrafficListQuery`、`TrafficListSnapshot`、`PacketRouteSnapshot`、`PacketRouteListSnapshot`、`PacketRouteListQuery`、`PacketRouteCloseCommand`、`RawApiEvent`、`PolicyProbeCompletedPayload`、`EndpointSetStateCommand`、`EndpointSetDirectionsCommand`、`EndpointOperationCommand`、`EndpointOperationCapabilities`、`EventFilter` 等）。
- **配置事务隔离**：`Engine` 改用基于已提交快照所有权的零计数标识（`CommittedBaseline` + `Arc::ptr_eq`）与 `RuntimeHost` 串行配置锁进行候选提交/回滚保护，不再维护全局配置修订号。
- **IPC / HTTP / gRPC JSON 载荷**：上述字段不再输出，且带 `deny_unknown_fields` 的命令与查询请求若继续传递 `expected_config_revision` 或 `expected_intent_revision`，将返回 `invalid_argument` / 反序列化拒绝错误。
- **事件与重放**：`zero.event.v2` 信封及事件载荷不再自动注入 `config_revision`；事件排序与重放继续使用 `event_id`、`sequence`、`occurred_at_unix_ms` 与 `core_instance_id`。
- **流量与分页**：移除 `TrafficListQuery.expected_config_revision` 与快照中的 `config_revision`；分页与统计边界继续使用 `core_instance_id`、`registry_revision`、`expected_registry_revision` 与 `stats_epoch`。
- **Packet 路由**：移除 `PacketRouteCloseCommand.expected_config_revision` 及列表/路由快照中的 `config_revision`；关闭校验保留 `route_id` 与 `expected_core_instance_id`。
- **外部消费者迁移指引**：
  1. 将 `capabilities.api_id` / `capabilities.schema_id` 与 `control_api_version` 检查更新为 `zero.api.v2` / `zero.event.v2` / `2`。
  2. 删除所有对 `config_revision`、`expected_config_revision`、`intent_revision`、`expected_intent_revision` 的读取与上行传参。
  3. 需要防止跨进程重启误操作时，继续使用 `core_instance_id` / `expected_core_instance_id`；需要追踪具体资源重建与统计周期时，继续使用资源级 `generation`、`registry_revision`、`session_registry_revision` 与 `stats_epoch`。

#### 2. 通信协议新增内核产品版本 `version` 字段

- **IPC / HTTP JSON 响应信封**：所有成功与错误响应顶层新增 `"version": "<kernel-version>"`（当前构建产品版本 `zero_api::KERNEL_VERSION`）。
- **HTTP SSE**：响应头新增 `X-Zero-Version: <kernel-version>`。
- **gRPC**：所有控制面 RPC 响应初始元数据新增 `x-zero-version: <kernel-version>`。
- 消费者仍可继续读取 `health.engine_build_id`，两者保持一致。

#### 3. WireGuard Endpoint 统一 `RuntimeHost` 生命周期与退休确认修复

- 修复活跃 `wg-in -> wg-out` Packet 路由存在时执行 `endpoints.restart(wg-out)` 导致 `StopOld` 等待旧路由释放超时回滚的问题：重启及禁用/方向收缩/移除事务现主动撤销受影响 Endpoint 的活跃 Flow 与 Packet 路由，并在统一预算内等待实际退休确认后再执行原生资源关闭与重建。
- 修复 `config.apply` / `config.apply_runtime` 移除 Endpoint 时未等待延迟释放的关联 Flow 退出即提前返回成功的问题：提交阶段捕获并追踪受影响会话及 Packet 路由句柄，确认退休后才返回成功；若提交后等待超时，明确返回“configuration committed; endpoint business termination was not confirmed; query current state”，不再假回滚或误报成功。
- 消除通用控制查询序列化层中硬编码的 `"zero.endpoint.wireguard.v1"`，改由协议观测器声明自身 detail schema 标识。

### 2026-11-28: taskless Stream admission and probe health

`runtime.native_stream_max_originals` 的省略默认值由 4 调整为 256；显式配置不变，实际原件仍受同一 Host 的 `carrier_max_total_originals` 总账约束，未完成原件、转移视图及调用方 ACK 不会提前释放额度。无 deadline 的取消／关闭回收共享一轮最多五秒的清理宽限，取消仍可中断；宽限到期不是 native close 成功，也不会作为持久清理故障保存。域名候选只在真实 socket-connect 失败且原原件确认退休后重试，协议／TLS 握手错误不重放。

本地容量不足继续是业务连接健康的中性结果，不隔离远端节点，也不将 `url_test` 改成逐请求 fallback。主动测速现在同样识别保留的 typed 本地网络／名称解析失败，将其视为环境不确定而非节点测坏；真实远端连接失败仍按既有熔断与重选策略处理。公开配置形状和 wire/API 不变。

### VLESS standard Source masks and XHTTP session ownership

VLESS 入站 TCP FinalMask 的普通 TCP/TLS/WS/H2/HTTP-Upgrade 与 gRPC/split-HTTP 入口改用同一 Host 原始账本持有的 inline 变换；冷准备只存原配方，真正材料在标准工厂 Build、凭据发布与 I/O 之前构造。删除这些生产路径的通道 worker 回退，保留 Custom 握手、Fragment、双向 Sudoku、原 native/control/endpoint、回压和独立半关闭。普通原生出站也显式选择 hosted 入口；原有 MUX/preconnect/mixed 前缀继续使用其实际已付材料及原载体。独立协议库便捷 API 继续保留原有执行能力。

XHTTP 跨请求 session 到期清理由私有 tokio task 迁到创建请求的真实 AcceptedCaller Scope，HTTP/1、H2 和 H3 均保留真实来源 publisher，上传 HTTP 连接结束后仍能等待另一连接提供下载或缺失序号。注册失败、未开始轮询及取消均移除匹配的原逻辑条目并唤醒等待者；逻辑条目退休不作为 native close 或 Scope join 证据。原有 1024 个 session 和 30 秒 pending deadline 不变，split-HTTP 默认 accepted task ceiling 从 520 增至 1544 以覆盖既有容量，显式 runtime 上限继续优先，reload 的有效预算比较同步采用同一默认值。

新增实际 SOCKS -> VLESS 的普通／复用 TCP 与 UDP、十种载体及 MUX 组合、双向大数据／半关闭、原 Source/provider 关闭回执，以及真实 accepted 原件下 session 到期／取消／join 的回归源码。按用户要求未编译、未运行测试；精确文件格式和静态调用链检查不代表运行验收。公开配置形状、API/events、ABI 和固定协议版本基线不变；Apple 授权、TEMP-WG-OUTER-UDP-01 运行验收及整体迁移继续保持未完成。


VLESS 入站解密的 resume 票据／重放缓存维护现由同一个标准 Source 工厂、生命周期和原 Scope 监督，启用 resume 时显式声明一个 Critical 内部任务；无 resume 仍不启动维护任务。TCP 与现有 framed carrier、mKCP 和 QUIC 的生产解密入口改用原 hosted cache，删除握手时隐式启动私有 worker 的生产调用链；独立协议库便利 API 单独保留。原票据时限、缓存容量、重放拒绝、加密 wire 与原件关闭职责不变。

UDP 多跳 codec 的 caller 交接改为必需的 Source 缓冲 grant 或同一 Host 业务内存账本；删除两个可空内存字段、旧 `wrap_with_memory` 入口和无预算生产编码／解码回退。原 Datagram／Stream provider、Scope、空包、多目标、codec 顺序及流量口径继续保留。本轮补充真实 Source/native provider 与加密／嵌套 codec 的回归源码，但按要求未编译和运行测试；公开配置、V1 API 与协议版本基线未调整。Apple 授权、TEMP-WG-OUTER-UDP-01 运行验收及整体迁移仍未完成。


本轮 TCP 生产调用者续作将 Direct／Node／设备流、完整标准 relay 以及兼容前缀之后的标准最后一跳的原 Stream 直接交给入口转发、HTTP Message／Upgrade 和探测；删除统一结果的旧 `into_relay_stream` 入口及这些调用者上的 `ClientStream` 重建。HTTP、SOCKS5 与 Mixed 标准 Source 直接接收原 pinned stream 和已捕获连接事实，保留同一 keep-alive 缓冲、认证计量、UDP TCP 控制、半关闭和原资源回执。明确暂留的 socket 协议交界仍接收其完整原兼容对象，不丢应用设置、传输控制或原有能力。

进程内 Rust 的 `MessageAction::Transfer.upstream` 和 `MessageTransfer::Upgraded` 两个方向现为标准 `BoxStream`，Upgrade 上游不再多套一层 `Box<TcpRelayStream>`。HTTP／SOCKS5 协议库原便利构造器保留；公开配置、V1 API、CLI、流量口径与协议版本基线不变。已补真实 Proxy 生产装配及非 Sync 原流的回归源码；本轮按既定要求未编译、未运行测试，不能据此宣告运行验收。Apple 授权、TEMP-WG-OUTER-UDP-01 运行验收及整体迁移状态仍保持未完成。


SOCKS5 Packet carrier 与 Shadowsocks codec relay 已统一使用实际标准角色图、原 TCP/BND UDP 和原缓存 owner。删除代理内 SOCKS association runtime、PacketPath 操作 SPI、兼容枚举、TCP 前缀里的影子 Datagram 配方和无主 socket/payload builder。TCP-only 插件 UDP 保留其标准非插件原件，UDP-only 插件 TCP 迁到真实标准 Stream/replay owner 且不会启动 UDP 插件进程；进程平台兼容与 TEMP-WG-OUTER-UDP-01 按原要求暂留。公开配置与协议能力不变，协议库独立便捷 API 保留；本轮不编译、不运行测试，不宣告运行验收。

Active VLESS ingress 改为直接使用配置节点的实际标准 Stream generation；无关业务 relay/selector 分支不再决定其生产者资格。VLESS/VMess/Trojan/Mieru 的跨协议调用统一执行标准 Stream/Datagram 与原池 owner，移除代理内 transport leaf、流恢复包装、UDP 最后一跳/双流 SPI 和保留前缀重连工厂。后台 VLESS gRPC 的 TCP mask 由实际 H2 原件执行，完整 dial policy 随原绑定传递。此项不新增公开配置、协议组合或控制面字段；协议库独立兼容 API 保留。回归源码覆盖实际 wire、复用及独立原件/Scope 回执，本轮按要求未编译和执行测试，不能据此宣告完整运行验收。Apple 进程树授权与 TEMP-WG-OUTER-UDP-01 仍单独保留。


第二轮控制预算续作保持V1控制信封、事件、命令超时、ACK/revision和CLI/FFI；新增可选
control消息字段省略不导出。IPC/HTTP/SSE/gRPC消费者与原Connection、Scope和序列化输出
原件接线仍在开发；新字段和局部测试不表示职责域关闭。详情见
控制原请求预算续作。

Packet route 控制查询改为同原表冻结编码，V1形状/分页/错误不变；新增可选
`runtime.packet_route_max_routes`（默认4096，省略不导出），低于未归还原件用量时
拒绝配置替换，不驱逐活跃业务。Rust 完整 RuntimeOptionsConfig 字面量需增加 Option
字段，Default 构造不变。见原表与额度续作。
当前仍为开发中实现，尚未取得最终候选资格。

本文记录会影响 GUI、SDK、面板、事件 Sink 或进程内 Rust 集成的控制面语义变化。公开接口与事件说明由 [ZeroDeNet 文档仓库](https://github.com/zerodenet/docs)维护；本文只维护 Core 的版本边界和迁移要求。

第二轮续作的内部 Rust 错误转发须保留 `ChannelError` 可选的结构化 cleanup receipt；
同 payload 的显式交接不替代 native/view/Scope/用户关闭。实际 Registrar 的 Scope 退休
观察和同 ConfigurationSource 的 quota 检查入口见
续作兼容说明。
Application 状态采样改由原 TaskScope 监督并等待真实 join，正常配置替换继续监督下一
实例。保留 V1 配置/API/events、CLI/FFI、ACK/revision 与计量语义，不需要消费者改动。
当前仍为开发中续作，历史局部限制/资格不代表当前完整迁移或最终候选已完成。

第二轮完整调用者续作新增两个可选的 Engine 统计字节预算：
`runtime.event_log_stats_max_bytes`（默认 8 MiB）及
`runtime.event_subscriber_stats_max_bytes`（每订阅默认 1 MiB），范围均为 1..=256 MiB，
省略不导出。按原实际账本检查缩额，低于 held 用量保留旧配置/revision/事件并返回 Busy；
控制 ACK、V1 信封和流量结算保持。TUN 初启/换代/恢复的内部 Rust 调用者接续同一
Catalog 停旧、额度安装及真实网络代次后的 cold refresh；取消不丢原件责任。
独立 inspect 与 quota 最终 worker 继续归原 ConfigurationSource。具体 Rust 接线见
当前调用者边界。
当前 Direct Packet/TUN 已有普通装配接线，完整 TX、其余调用者/旧链删除与全部预算仍在
实现；下文先前“gate 未开启”等阶段性说明不作为当前状态。未取得统一最终候选资格，
不要求客户端/面板修改，不改变 TEMP 的原有范围。

进程内 Rust 的 Packet 缓冲现保留 `PacketBuffer` 原件，`PacketRequest` 需显式提供
实际返回 codec 布局，工作区声明增加原控制缓冲。新增 Source/Metadata/QUIC runtime
预算保留省略导出和协议原默认；V1 消费者无需修改。具体 Rust 接线与开发中资格边界见
同原件 Packet 内存与 Source 生产预算。

Windows Pipe 原件工作区新增可选生产总字节额度
`runtime.control_pipe_max_workspace_bytes`（默认2MiB，省略不导出），由既有
ControlBudget按实际provider预付并保留到原件/任务/Host ACK确认。
进程内Rust `ControlBudgetLimits/Usage` 新增 `pipe_workspace_bytes` 字段和对应charge；
V1/API/events、CLI/FFI与消费者无需改动。具体计额及尚待资格边界见
控制原件工作区。

## 消费者如何判断兼容性

外部消费者连接内核后应依次检查：

1. `health.engine_build_id`，确定实际运行的内核版本；
2. `capabilities.api_id` 和 `capabilities.schema_id`，确定请求与事件信封版本；
3. `capabilities.features`、`build_features` 和协议矩阵，确定当前构建实际启用的能力；
4. 本文对应版本的语义变更，再决定是否启用兼容分支。

兼容性标识的含义：

| 标识 | 当前值 | 何时必须变化 |
|------|--------|--------------|
| `api_id` | `zero.api.v2` | 请求、响应信封或既有字段出现不兼容 wire 变化 |
| `schema_id` | `zero.event.v2` | 事件信封或既有事件字段出现不兼容 wire 变化 |
| `engine_build_id` / `version` | Cargo 包版本 | wire 兼容但行为、时序或恢复语义发生变化 |

新增可选字段、未知事件类型和新增 capability 通常保持向前兼容；消费者必须忽略不认识的可选字段和事件。改变 ACK 时序、快照含义、增量合并规则、重放范围或既有字段含义，即使 JSON 形状不变，也必须在本文登记。

SOCKS5/mixed 的标准接入迁移保持既有 TCP/UDP 线格式、认证、逐包路由和计量，未增加客户端或面板工作流。`runtime.udp_direct_max_sockets` 是可选的每标准 UDP 关联 Direct 原生 socket 上限（默认 64，范围 1..=4096，按需创建）；省略时配置导出不增加字段，API/schema 标识不变。超过上限会拒绝新原生 socket，既有复用继续；需更多独立策略 socket 的部署可显式调整。内部 Rust 接入者需迁往现有 ComponentFactory/InboundSource/Datagram 角色，旧 SOCKS5/mixed listener、association handler/dispatcher 和无所有权 UDP setup 接口已删除。

Direct TCP-only 与既有同端口 TCP/UDP 入站整体迁入标准 ComponentFactory/InboundSource/Stream/Datagram，删除 Direct 旧 listener 准备/绑定和 tcp_and_peer_datagram 执行链。保留固定目标/默认端口、目标缺省静默关闭、Flow 身份/计量、空 UDP 包、客户端隔离与 TCP 半关闭。UDP 绑定使用 TCP 实际选择的本地端点；原始 UDP owner、peer 真实 Scope、Direct egress 和逻辑归还全部确认后才能替换。公开配置/API/events/FFI 不变，客户端和面板无需修改；标准 source 执行器随内核内置，原 `standard-stream-inbound-runtime` feature 名继续接受。内部 Rust 的 `ResourceDeclaration::DatagramListener` 字面量须明确 `accepted`：普通 UDP listener 为 `None`，标准 native peer source 声明独立的有限 peer/队列预算。没有扩大协议组合、native 登记或 WireGuard 临时例外。

Mieru TCP/原生 UDP underlay 入站均使用协议自有标准 ComponentFactory/InboundSource 与 Multiplex/Stream/Datagram，删除 Mieru 的 InboundListenerCapability 和最后一条 adapter 旧 listener。内部 accepted 任务/资源类型统一为 AcceptedCaller/AcceptedTasks/AcceptedResource，保留真实 TCP 或 Datagram 来源；原生 UDP admission 用同一宿主 Scope 的真实 TaskId/witness 领取唯一 peer 作用域，有限任务/逻辑资源预算按需使用。物理可靠传输 driver、并发逻辑握手、TCP carrier 和 UDP 原始 provider 均纳入现有任务/资源账本；peer 返回与原生 listener 关闭凭据分开确认，不能用 Drop/取消或端口可用代替。UDP 域名监听保留受宿主监督并 join 的真实解析再绑定，候选地址仅在原始失败已确认安全关闭后按有限额度回退；字面地址单次启动额度保持。peer 执行仅保存弱 Registrar，不自持任务宿主。保持既有认证、可靠传输、协议字节计量、逐会话策略及原协议关闭回复；旧任务、用户和原始 I/O 清理确认后才能启动替代资源。公开配置/API/events/FFI 不变，客户端与面板无需调整；没有开启普通 Mieru 出站登记、扩展协议组合或扩大 WireGuard 临时例外。

Shadowsocks 无 SIP003 插件的原生 TCP/UDP 入站接入协议自有标准 ComponentFactory/InboundSource；该范围不再调用旧 listener capability。冷准备只校验并保存完整凭据，真实宿主确认停旧后 Build 才发布到原 profile 的用户权威。保留密码套件、SS2022/SIP023、认证策略、计量及 SS2022 地址迁移后跨目标复用原关联 socket。标准 Datagram 增加逐包认证事实和来自实际 flow 的协议关联返回值，现有 UDP source 以已认证关联分组，协议拥有编解码和最新认证返回地址，宿主持有原始 listener/peer/egress 与 Scope。SIP003/SIP003U 仍单列兼容所有权，Shadowsocks 的 legacy capability 尚未整体删除；不能据此宣称剩余 adapter 或重构已完成。公开配置、API、events、FFI 与客户端面板工作流不变，未扩大协议组合、native 出站登记或 WireGuard 临时例外。

WireGuard 最后旧 listener 迁入标准 ComponentFactory/InboundSource/Packet，进程内私有 InboundListenerCapability、PreparedInboundListenerOperation、InboundDefinition、BoundInbound 和旧 listener prepare/bind/execute 已删除。标准 Packet 补齐可选的原始 UDP 来源、link MTU、接收代际/本地地址事实与宿主边界观察；默认 PacketReply/AcceptedPacket 方法仍可由现有实现沿用。真实 wire task、路由和子任务归同一实际宿主，原始 provider 与 joins 确认后才能重绑。共享 endpoint 双向复用、同 crypto 状态恢复、热更新/依赖重启、IP 分片和计量保持；TEMP-WG-OUTER-UDP-01 的既有 outer_udp_proxy/reconnect 临时边界单独保留，没有因接口删除而解决或扩大。公开配置/API/events/FFI 与客户端面板对接不变，仍为 v0.0.3 / develop。

Shadowsocks SIP003/SIP003U 的三种既有 TCP/UDP 模式整体使用标准 Inbound 工厂和真实进程/I/O 宿主，删除旧 adapter listener、InboundCarrierPlan/InboundCarrier、ShadowsocksInboundPluginPlan、TcpAndDatagramInboundListenerOperation 与 InboundConnectionContext 执行链。进程内 Rust 使用者改用现有标准工厂 Options::with_plugin；内部资源契约补齐有限 ListenerHandoff、实际端点和原始 readiness probe，TCP2022 维护任务进入实际 Scope。公网原件确认关闭后才能将端口交给 Child，直接 Child reaping、宿主 I/O 原始凭据和任务 join 全部确认后才替换；没有以此声明进程后代容器或开放普通 native Process catalog。配置 JSON、API/events/FFI、SIP003 环境/参数、SS wire 和客户端面板对接不变。WireGuard 临时边界及普通 Mieru/native MUX 出站准入不变。

VMess 入站 TCP/UDP/MUX 迁往协议自有标准 source，删除旧 adapter listener、InboundListenerCapability 和 `VmessInboundAcceptedRoute` / `accept_standard_route` 中转。TCP cipher、TLS/WS/gRPC、AuthID replay、UDP packet/raw 检测、公开 `vmess` 协议名、原计量及热凭据更新保持；共享真实宿主 Scope 和原始资源关闭凭据。独立 VMess/Trojan feature 补齐现有 Datagram 运行时依赖，不再借默认 feature 集合完成所有权装配。公开配置/API/events/FFI 不变，客户端和面板无需修改；不扩大 native 出站登记或 WireGuard 临时例外。

Trojan 入站 TCP、UDP 与 MUX 迁往协议自有标准 source，删除旧 InboundListenerCapability 和 listener 执行桥；保留 TLS/WS/gRPC、认证、协议字节计量及既有线格式。逻辑 UDP 使用同一宿主 Scope 和可复用的有限原始资源槽，实际 driver join 与原始 provider 清理完成前不能复用。内部 Rust RequestMultiplexer 增加有默认实现的认证/关闭/取消访问；公开配置、API、events、FFI 及客户端面板对接不变。此项不代表其余六个 adapter 已迁移，也不扩大 native 出站登记或 WireGuard 临时例外。

Hysteria2 既有 QUIC TCP/UDP 与可选 HTTP/HTTPS 伪装站点整体迁往协议自有标准 ComponentFactory/InboundSource 和现有 Stream/Datagram/Multiplex 契约。删除其旧 listener capability、独占 authenticated-QUIC/group/multiplex 执行器及无调用者的旧 proxy QUIC 接收链；进程内 Rust 装配应消费标准工厂，不能再调用这些私有运行时接口。QUIC、额外 TCP、文件和 TCP/Unix origin 共享真实宿主与任务监督，原始 close receipt、转交用户归还和 Scope join 全部确认后才能替换。公开配置、API、events、FFI、认证/UDP 线格式和客户端面板对接不变；保留既有主 QUIC 字面地址限制与站点域名支持，不扩展协议组合、普通 Mieru/native MUX 出站登记或 WireGuard 临时例外。

VLESS 入站仅登记实际标准 ComponentFactory/InboundSource，删除 adapter 的 InboundListenerCapability、listener.rs 和独占的旧 peer/recorded 执行链。进程内 Rust 接入者不再使用 `VlessInboundListenerRequest::accept_mkcp_peer` / `accept_recorded_mkcp_route`，应消费协议工厂的标准请求；没有新增替代 SPI。mKCP、可选 TLS 与 REALITY 各自保留原有能力，mKCP+REALITY 和无 QUIC 的 Hysteria 仍按原配置校验拒绝，不开放组合。公开配置/API/events/FFI 不变，客户端和面板无需调整；原始资源与 Scope 的关闭确认仍先于替代启动，WireGuard 临时例外和未资格原生资源不因接口删除而关闭。

已迁标准接入的受控 business TCP carrier 现在随实际 accepted 资源退休，旧连接的原始 socket 不再仅等待下次拨号回收。apply 对受影响路径继续等待真实用户/任务与原始关闭凭据；这修正内部资源时序，不改变配置、线格式或 API/schema 标识，也不授权客户端/面板改动。

共享 carrier 继续保留真实 caller 的原始失败诊断；Auxiliary 业务任务因断开/撤销结束不再被提升为共享 native 故障，Critical worker 与真实 native 失败仍按原始来源报告并保留失败边界。

第二轮云端候选增加按实际 owner 消费的可选 DNS/Mieru/HY2/native-stream/VMess-gRPC/control 预算及 Direct Packet `write_queue`，旧省略字段导出形状保持。容量不足拒绝新增或对已有订阅背压，不驱逐活跃业务或有效 replay。内部 Rust 的原件观察、device cold/recovery/publication、同源 quota/TLS 和有限 FIFO 接口变化见 兼容记录。这不是完整架构、全部出站/Packet/process、跨平台或 GUI/面板资格通过的声明；未完成实现和 TEMP 债务仍单列。统计 sampler 已改用实际 blocking Scope join；endpoint 最终提交同时收尾 DNS token 并观察实际发布设备。对尚无原件关闭证明的 VMess gRPC/Mieru 跨执行方式切换，候选在源修改/停旧前拒绝并保留当前 revision 与旧 TCP；这是未完成迁移的明确限制。ControlledPacketDevice/owned PacketTx 是基础接口，普通 Direct Packet/TUN 生产 gate 未开启。

Linux 进程原件续作增加内核 Rust 的 cold owned-process grant，保留实际 actor Scope 与原生进程树/描述符关闭分证据；公开 wire 与消费者无需改变。此时 SIP 生产消费、总体预算与其他平台仍有实现，接口出现和底层通过不代表完整迁移。详见上述兼容记录。

后续续作增加 Windows Job 原件、同 job 的真实端点预留/消费授权与可选 process job 预算，
以及 Packet 的实际 MTU、预付读取与原存储派生契约。H2 客户端原入口改为同调用者推进
原连接。省略配置字段及 V1/API/events/CLI/FFI 不变；内核 Rust 构造者和自定义 storage
的适配要求见兼容记录。真实 Windows/macOS、SIP、WG/TUN、剩余出站与全域预算仍逐项
收尾，不能据此视作完整候选、客户端同产物或跨平台资格。

原 Packet Source 的异步获取、唯一读任务 checkpoint 和按需同 Slot 进程初始化要求
内核 Rust 构造者使用实际 Scope/native binding，并给出原协议启动期限。新增 SS UDP
响应票据的每 Flow/总体可选字段省略不导出，普通生产消费尚在整轮组合。具体 API 和预算
口径见上述兼容记录；本次没有改变 V1 wire、ACK/revision、事件、CLI 或 FFI，未取得
完整候选或客户端同产物资格。

## 版本矩阵

| 版本 | 影响面 | 迁移结论 |
|------|--------|----------|
| `Unreleased` | 共享资源替换、VMess cipher 配置、Raw-IP Direct 资源关闭 | 已迁移的严格路径与 WireGuard `outer_udp_proxy` 均确认停旧后才启动替代；旧私有 `zero` 配置需迁移为 `zero-plus`；Raw-IP 已覆盖路径使用真实任务与原生关闭凭据 <!-- version-contract:unreleased-row --> |
| `0.0.1` | 首个统一正式版、TUN 路由恢复 | 发布编号重置；配置与控制面仍为 V1，旧版本需手动安装 |
| `0.0.16-rc.202609070904` | Direct 入站、监听热更新、构建能力发现 | Direct 默认绑定 TCP 与 UDP；仅需 TCP 时使用现有 `udp.enabled: false`，面板按能力事实判断支持 |
| `0.0.16-rc.202609060636` | CLI 配置预检查、内核安装器 | `zero validate` 不再启动运行时或访问 Fake-IP / 配额持久化状态；可与运行中的内核并行校验 |
| `0.0.16-rc.202609051609` | - | No pending compatibility changes |
| `0.0.16-rc.202609050728` | GUI 首次启动、进程内 Proxy 集成 | 空入站且无 TUN 配置进入管理待命；控制面可应用第一个监听，移除最后监听后继续待命 |
| `0.0.16-rc.202609041712` | - | No pending compatibility changes |
| `0.0.16-rc.202609041703` | - | No pending compatibility changes |
| `0.0.16-rc.202609041004` | - | No pending compatibility changes |
| `0.0.16-rc.3` | - | No pending compatibility changes |
| `0.0.16-rc.2` | - | No pending compatibility changes |
| `0.0.16-rc.1` | - | No pending compatibility changes |
| `0.0.15` | - | No pending compatibility changes |
| `0.0.15-rc.4` | - | No pending compatibility changes |
| `0.0.15-rc.3` | Diagnostics API 消费者、Connector 运维与事件 Sink | `diagnostics.trace_route` 改为执行真实会话路由追踪；Connector 对事实事件施加有界内存与可选 outbox 背压，采样事件改为仅 best-effort 且不持久化；默认重试次数由 3 调整为 10 |
| `0.0.15-rc.2` | 构建脚本、事件消费者、Webhook 接收端 | 公开 Cargo feature 改用 kebab-case；引擎生成的 `event_id` 增加每次启动唯一的随机 epoch；开发期固定中心 API 被撤销，Connector 收缩为通用 Webhook 事件投递；认证项速率改为 Zero 主体策略聚合 |
| `0.0.15-rc.1` | 进程内 Rust `EventSource`、事件 Sink | Rust 实现者必须迁移到实时 `EventStream`；IPC/HTTP/gRPC GUI wire 无变化 |
| `0.0.15-rc` | GUI flow 生命周期 | 订阅 ACK 后以 `flow.snapshot` 建立活动连接基线，再合并 flow 增量 |

## Unreleased

配置持久化的输出、旧文件及恢复记录现由原 Host 控制预算持有，原件 FD/补偿与
revision/ACK语义保持。进程内 Rust 持久化装配使用实际 book/candidate；真实 Engine-only
入口仍独立，不作为 Kernel 后备。V1、CLI/FFI和客户端面板无需变更，当前仍为开发续作。

### 控制 Health 与 Capabilities 的原件投影

HTTP、IPC 和 gRPC 从同一 Proxy/Engine/设备/协议登记读取 Health 与 Capabilities，
先由原响应账预付必要标量、descriptor 和排序行存储，再编码原 V1 形状。
build-feature、配置标签及协议静态能力事实保持借用；不另建查询执行器或资源池。
已有 owned QueryService/TrafficStatisticsCapability API 继续承担独立 Rust 调用者职责；
新增借用投影及其纯事实构造不改变配置/API/events、CLI、FFI 或面板消费者。
对应回归位于 Proxy control_query/tests 和 gRPC messages/proxy_query/tests.rs。

### 同一原件清理故障与实际退休

内部 Rust `CloseReport` 增加 `resource_failures`；完整 struct literal 需提供该字段或使用
`..Default::default()`。实际组件的协议控制器、声明资源控制器故障以真实 instance 和
controller phase 进入既有 Plan 归档，不再伪装为任务失败。TaskId 和 TaskFailure 语义保持。
故障接收与原件、逻辑用户、Scope join/Host ACK 是独立事实；缺少匹配关闭凭据继续阻止
替换。同一原件晚清理完成后可以推进退休，原始故障仍交给原 supervisor，不因恢复删除。
对应回归位于 `crates/runtime/src/component/tests/replacement/resource_fault.rs`。
V1 配置/API/events、CLI、FFI 及面板 wire 形状保持，无需消费者迁移。

### 第二轮内部 Datagram 原件转交续作

进程内 Rust `ResourceDeclaration` 新增借入专用 `ControlledServiceDatagram`；穷举实现需
处理新变体。`LoanDatagramIo::association()/wire_association()` 区分实际逻辑调用者与
原 Tx/Rx 绑定，`into_session` 的真实 codec 须使用原 wire ID；SS 借入 consumer 已配对。
`BorrowedPacketSegment` 使用同 Factory Scope 的真实 driver 和既有队列，关闭须分别
确认原件、join 和 Host ACK。现 QUIC 完整生产 consumer 仍在实现，尚非最终资格。
具体调用者与 Rust 适配见同原 Datagram 转交。
V1/API/events、CLI/FFI 和客户端面板保持兼容，无需消费者迁移。


### v0.0.3 云端配置资源与 Hysteria2 出站

Config 的运行资源编译迁入 `zero-runtime::configuration`。Rust 嵌入者应消费准备值；Engine 保留领域快照/策略/revision 与原有公开入口，资源持久化和恢复委托同一个 ConfigurationSource。Proxy 的跨组件提交仍使用唯一 RuntimeHost 的 ApplyOwner，已受理操作由宿主持有到最终 ACK；应用 reconciler 必须确认失败候选真实退休后才恢复。Engine-only/FFI 不扩大为网络宿主。

Rust `RuntimeConfig::load_from_path` 的文档 I/O 入口删除，嵌入调用方改用 `ConfigurationSource::load_document`；需要继续准备或持久化时，持同一 `Arc<ConfigurationSource>` 调用 `load_initial_configuration` 并传入 `PreparedConfiguration::prepare_startup`。已有 `validate_config` 保留；已准备输入可用 `validate_prepared_configuration`，避免重复打开规则资源。CLI validate、connector-state 与 reload 的文档读取也使用真实源原件，V1 校验和控制消息形状不变。

初始 URL 规则预取复用既有应用 TCP 原件和 TaskScope 实现，下载为有限队列的流式 HTTP/HTTPS，保留相对路径、验证 TLS、GET 重定向、URL Basic 认证与新鲜/陈旧缓存语义。网络转交用户、任务 join 与原始 native 控制器实际关闭后才重定向或使用缓存；临时文件同步及原件 close/matches 后才安装不可变缓存，取消不丢原件或凭 Drop 放行 Engine 构建。

Root Hysteria2 出站统一到协议拥有的同一真实认证池和标准角色；删除私有 TCP/UDP 桥及最后无调用者的 SessionTcpHandshake/SessionTcpConnectOperation。保留协议库公开 standalone convenience 范围，不作为 root 回退。CA 材料在同一启动准备中读取，旧配方恢复使用已准备的原 crypto；原始用户归还、TaskScope join 和 native close 独立确认。

没有改变 V1 配置/API/events、CLI、FFI ABI 或协议基线，也没有增加协议组合。GUI/面板、特权 TUN、其他平台及 1 CPU/1 GiB 仍待最终候选真实验收；TEMP-WG-OUTER-UDP-01 保留未关闭。

运行配置增加可选的 `runtime.event_network_max_tasks`、`event_network_max_originals`、
`event_network_max_lookups`，默认分别为 1024、256、256，范围 1..4096；
省略时导出仍省略。实际应用网络 Epoch 使用这些限制，并与同一个 RuntimeHost 的
Carrier 总原件额度共同约束；不是第二个连接池。初始规则下载持有的
`ProxyPreparation` 在原网络、缓存原件及 Scope 清理确认后移交 `Proxy::from_preparation`，
继续使用同一个 Host。Rust 嵌入者使用应用网络构造器时须提供该 Host 真实签发的
component identity 与实际 root；不能自行拼装 ID 或建立替代 Host。

进程查找不再暴露无 owner 的执行入口；实际 lookup 在原 caller Scope 内登记阻塞
worker，持有平台原始 File/DIR/HANDLE 和同 Host 原件额度，原生关闭、worker join 与
Host ACK 分别确认。Logical Packet 注册只观察真实软件 driver 和同 Scope 的计额责任，
不会签发物理设备或 outer carrier 的 native-close 凭据；唯一 TEMP 债务不因此关闭。

### HTTP 标准监听与原始连接所有权

HTTP 字面量及域名监听使用协议的 `ComponentFactory`/`InboundSource` 和真实宿主所有者，HTTP 的旧 listener capability/operation 准备已删除。接受条目、任务登记与关闭接收方来自同一个原始监听；热更新继续先确认旧资源关闭，再装配替代，候选失败后使用实际旧配置恢复。域名沿用系统解析，在原始 Scope 内监督实际 lookup worker 并等待其真实 join，冻结系统顺序的多个地址，失败原始句柄明确关闭后才允许尝试下一地址；所有尝试共用一份有限 native 创建预算。HTTP CONNECT、Forward、逐消息路由与计量、keep-alive、Upgrade 保留既有线格式和 V1 控制面形状，客户端与面板沿用既有接入方式。

该路径按需记录最多 4096 个在用、退役或 Unknown 原始连接，每连接一个宿主主任务；达到上限暂停 accept，不预建任务/连接。当前额度由内核装配提供，统一的用户配置入口尚未完成。剩余 10 个 adapter 的旧 listener 链仍未整体迁移，本项不是接入职责域或整体重构完成的证明。

### WireGuard outer_udp_proxy 原件关闭与无重叠换代收口

历史状态（2026-10-31）：早期 `outer_udp_proxy` 及重连历史的兼容生命周期曾保留 30 秒退役宽限与私有执行链（`TEMP-WG-OUTER-UDP-01`）。当前源码已整体切入标准 Source、真实 wire/reconnect `TaskScope` 与逐次尝试的原件/用户账本，私有构造器、独立兼容重连 worker、30 秒重叠宽限及旧 slot 支架均已移除；重连、对端地址漫游、网络/DNS 换代与失败回滚均先归还旧视图并确认原 provider 关闭凭据与 `TaskScope` join 后才申请替代资源，无新旧重叠。对应回归位于 `crates/proxy/src/adapters/wireguard/lifecycle/tests/production.rs` 与 `crates/proxy/src/runtime/raw_ip/device/tests/production/standalone/outer.rs`，`TEMP-WG-OUTER-UDP-01` 已正式关闭。

本收口不新增协议组合，不改变公开 V1 配置/API/events、CLI 或 FFI，客户端与面板无需改动。

### VLESS and Trojan root MUX prefixes for VMess gRPC UDP

Ordinary root-prefix admission extends to qualified literal/default-dial VLESS with explicitly enabled, equal XUDP/MUX concurrency and to Trojan MUX. The protocol factories expose Stream-only roles; compatible UDP uses the same actual shared pool, native owner and supervised physical driver. VLESS preserves its XUDP global ID and packet compatibility entry; ordinary non-XUDP UDP is not silently converted. Trojan retains its fixed-target/raw-packet constraints. Non-root/nested and other unqualified compositions remain on their existing ownership boundary.

The stable node ownership fence and the complete actual carrier description are separate: changing a WS profile changes the native recipe and requires confirmed old-original cleanup. Existing `runtime.native_mux_max_carriers` applies with its unchanged default and optional serialization. No additional public configuration fields, V1 API/event shapes, FFI or client/panel project changes are introduced.

### Ordinary VMess MUX root prefixes for VMess gRPC UDP

The ordinary develop/v0.0.3 catalog admits the qualified literal TCP/TLS/WS VMess MUX root-prefix subset used by non-MUX VMess gRPC UDP relays. It advertises the actual Stream role and original shared-pool ownership; ordinary TCP roles and compatible UDP calls delegate to the same supervised physical pool while retaining existing protocol framing and accounting. Non-root/nested or unqualified combinations, ordinary VLESS/Trojan native MUX and Mieru remain on their existing compatibility boundary. Previously exposed legacy resources cannot be adopted after cache eviction or transport changes of the same node.

Optional `runtime.native_mux_max_carriers` bounds on-demand physical carriers and their tasks per admitted pool (1 through 4096, default 4). Omission retains the exported configuration shape. This intentionally replaces unbounded native-pool growth with a finite resource ceiling; exhausted live/retiring capacity fails explicitly without spawning another pool. Existing V1 APIs/events, FFI and protocol configuration fields are unchanged; client and panel projects are not modified. Rust callers constructing `RuntimeOptionsConfig` with exhaustive struct literals must initialize the new optional field or use `..Default::default()`.

### VMess gRPC UDP with shared-state and hosted pooled prefixes

On develop/v0.0.3, ordinary standard Stream prefixes may retain non-I/O shared dependencies such as the actual Shadowsocks TCP2022 replay owner instead of reverting the whole gRPC UDP relay to legacy preparation. Their wire handshakes, dependency/task ownership and Datagram Flow/Outer accounting are preserved.

The explicitly hosted VLESS/VMess/Trojan MUX roles additionally return real logical Stream loans with their original physical-pool lineage. The final gRPC owner installs the actual loan before later handshakes and retains its original H2 task owner. Middle pools retain upstream loans; host generation edges order consumer and donor retirement before replacement. Returning a logical stream does not certify donor native closure. The ordinary native MUX/Mieru registration gates remain closed; these hosted combinations do not qualify every pooled or mixed production path.

No public configuration, V1 API/event shape, FFI or protocol framing changes are introduced. Client and panel projects are not modified. Legacy interfaces remain for unqualified existing callers; migrated standard paths use the actual executable roles. In-process Rust implementations overriding the internal `UpstreamOpener::prepare_controlled_stream_async` migrate to `acquire_controlled_stream`; the redundant public async prepared surface is removed. Synchronous native preparation remains for owners that must persist the actual controller before awaiting I/O. Errors preserve their business identity, and DNS preparation failures cannot enter TCP address retry.

### VMess gRPC UDP over standard Stream relay prefixes

On develop/v0.0.3, ordinary non-MUX VMess gRPC UDP relays with default dial policy and task/pool/dependency-free standard Stream prefixes dispatch directly through the actual Datagram role and existing logical UDP session/accounting executor. The host owns the one physical root TCP carrier, executes each protocol's Stream handshake inline, and then uses the original TLS/gRPC implementation and scoped H2 driver. The original business grant is bound to the selected final endpoint and full actual prefix generations; selected role failures cannot reopen via the legacy UDP executor or direct dialing.

The existing host generation graph propagates prefix changes to the actual consumer. Replacement waits for transferred users, original drivers, prefix leases and original native close receipts before starting successors. A domain root uses the same configured native Node DNS provider; the final hostname is delegated through the prefix and retains its TLS/CA identity and logged upstream. Only physical TCP failures before prefix handshakes may try another DNS address, after confirmed original close. Mixed, pooled, non-default-dial and otherwise unqualified prefixes retain their existing compatibility callers; native MUX/Mieru registration remains closed.

Public configuration, protocol frames, Flow/Outer accounting, V1 APIs/events and FFI remain unchanged in this increment. Client and panel projects need no adaptation and are not modified. This is a qualified relay migration, not completion of all legacy relay interfaces or the whole architecture plan.

### VMess gRPC UDP with component-owned Node DNS

On develop/v0.0.3, non-MUX VMess gRPC UDP with domain node endpoints may use the standard Datagram production role when the configured DNS servers support the actual native query provider (literal/bootstrap peers, no System/detour backend, required encrypted-DNS features compiled). Cold selection checks the candidate DNS configuration before migration. DNS failures after selection remain failures; they never select the same node's legacy UDP executor. Other configurations retain their existing compatibility path.

The same RuntimeHost owns the shared DNS provider and its transitive gRPC consumers. Queries use the configured Node policy, real query TaskScope and original socket receipts. Native and legacy cache entries are isolated within the same configured total LRU/TTL budget. The configured hostname remains the TLS/SNI identity and logged upstream; the selected IP remains the actual connection endpoint. Address candidates are attempted serially, with the failed original confirmed closed before another socket is acquired. Network changes fence pending answers and new gRPC acquisition until old users, drivers and original controls have settled; changing DNS configuration applies confirmed StopOld-before-BuildNew to the dependency and its consumers.

Public configuration, protocol framing, Flow accounting, V1 APIs/events and FFI are unchanged in this increment; clients and panels require no adaptation. TCP, relay, external ECH, System/detour DNS and native MUX/Mieru registration remain outside this increment. This records the qualified path, not completion of the whole architecture migration.

### VMess gRPC UDP with component-owned CA files

On develop/v0.0.3, non-MUX VMess gRPC UDP with literal node endpoints and supported prepared TLS now uses the standard Datagram production role with external CA files. Relative CA paths resolve beside the configuration. The actual host reads one bounded CA snapshot during component start; new flows use that snapshot. Replacing the configured CA path or file budget uses confirmed StopOld-before-BuildNew, including transferred users, the original H2 driver and native carrier receipts.

The optional `runtime.file_read_max_bytes` configures the per-file snapshot budget (default 8 MiB). It must be positive and leave room for the overflow probe. Configurations using larger CA bundles must set a larger budget. Omission preserves the previous exported runtime JSON shape. The existing `tls.ca_cert_path`, V1 API/events, control transports and FFI remain supported; clients and panels need no changes for existing configurations. File-read, PEM or trust failures remain errors rather than silently selecting the legacy UDP executor. In-process Rust integrations constructing `RuntimeOptionsConfig` exhaustively must add `file_read_max_bytes: None` or use `..Default::default()`. Hostname/ECH/relay and MUX admission remain separately scoped.


### Protocol-owned TCP preparation and MUX owner isolation

VLESS/VMess/Trojan compatibility TCP preparation now materializes its protocol leaf from the actual configuration source, without retaining an adapter-runtime factory closure. TCP errors remain deferred until TCP selection. The same real protocol MUX map distinguishes outbound owners and their complete static transport configuration: an existing carrier cannot bypass changed TLS/WS authentication or attribute another outbound's I/O to the original owner. Same-owner TCP/UDP reuse remains supported. Public config, API, events, FFI and protocol framing are unchanged; clients/panels need no adaptation. Cache isolation/eviction is not native close confirmation; existing confirmed replacement and production admission gates remain in effect.

### Rejection cleanup and protocol startup supervision

Configuration rejection confirms and reports the failed candidate's original bind-owner cleanup before rebuilding last-good component, TUN or DNS resources. Incomplete cleanup continues to block acquisition, and published closed faults cannot mask another pending original. WireGuard recovery retains its original crypto state. SIP003 startup observes actual child exit while its TCP readiness probe is pending and retains the same failure/child owner without respawning. Source-relative HY2 TCP preparation removes another claim wrapper while retaining the same protocol-owned pool and CA path semantics. Public configuration, control API and protocol framing are unchanged; native production gates remain in effect.

### TCP pooled compatibility execution convergence

Mieru pooled TCP relays now use the common socket executor and the existing protocol-owned lazy pool lookup. Socket and transport TCP connect/relay contracts share one owned operation per kind; TCP no longer adds the forwarding-only prepared transport wrapper. This removes adapter-specific relay preparation/execution shells while preserving the actual pool, prefix identity, generation and single-use carrier behavior. Pool-open errors retain their original typed source. Public configuration, API and wire framing are unchanged; native production admission and confirmed old-resource cleanup remain required.

### Mixed TCP relays select standard Stream suffixes

Mixed TCP relay chains select the ordinary Stream suffix after the last unmigrated node directly from the actual catalog, without requiring standard nodes to provide legacy TCP claimers. Unmigrated pools retain their original shorter prefixes until actual carrier borrowing and closure qualify. Standard hops retain actual generation references and check host admission before opening the selected prefix. A failed component catalog for an explicit request returns its original error instead of silently choosing legacy TCP. The compatibility prefix grants no new native ownership or direct fallback; possibly submitted failures cannot replay. Ordinary socket and Direct preparation remove redundant claim wrappers. Public configuration, API schemas and protocol framing are unchanged. UDP/device prefix callers and unqualified resource owners retain their existing explicit migration gates; no additional production factory is enabled.

### Standard outbound Datagram association execution

SOCKS5 UDP association dispatch now consumes the compiled standard Datagram role through a protocol-neutral runtime owner. The upstream handler-provider registry and opaque resume probing are removed. Endpoint references use actual component generations without retaining credentials or previous configurations. Reopening after replacement, idle expiry or send failure waits for the retained original session controller's complete close receipt; cancellation and incomplete cleanup retain that owner and block acquisition. Stale plan errors keep their structured channel cause, and local cleanup errors retain the original source without penalizing an unattempted upstream. The internal `upstream-association-runtime` feature now declares its required UDP response support, without relying on SOCKS5 to enable it. Existing public protocol feature sets, configuration, control-plane schemas, protocol framing and wire-byte accounting remain unchanged. This does not qualify missing native dual-original providers or enable additional production factories.

### Background carrier borrowing tracks actual cross-owner generations

The develop/v0.0.3 internal qualification assembly records actual background borrowing dependencies before I/O. A changed or removed donor propagates retirement through its consumers; confirmed original closure, task joins and transferred control/user settlement still precede candidate start. Taskless native stream/datagram custody retains its actual original controller and explicitly has no driver. In-process users of `zero_platform_tokio::controlled_carrier::CarrierOrigin::driver` must handle `Option<&TaskJoinWitness>`; `None` cannot substitute for native close evidence.

Public configuration, V1 API/events, IPC/HTTP/gRPC and FFI ABI are unchanged. Ordinary Mieru background production registration remains disabled pending the complete provider and qualification gates; this internal Rust contract does not advertise additional public protocol support.

The internal `ResourceDeclaration::ControlledMetadataDatagram` and `ResourceAccess::register_metadata_pool` support on-demand original ancillary sockets for the same host Scope. Rejected unused-view claims remain with their original owner; successful native retirement requires the actual original user/driver graph and main/probe close receipts. Startup-only `MetadataDatagram` semantics and public configuration/control schemas are unchanged. This does not enable ordinary Mieru production registration.

### RuntimeHost shared-resource replacement confirms StopOld before BuildNew

The develop/v0.0.3 host now owns the component catalog and the existing single accepted configuration task. Protocol lookup no longer owns the lifecycle catalog. Rebuilding a shared/native owner revokes affected admission and waits for transferred users, actual component tasks and original provider close evidence before building its replacement. Timeout, a dropped waiter or a protocol-only report cannot grant a second instance. A failed candidate must close before last-good reconstruction, which creates a new generation rather than reopening the stopped handle.

Affected connections may disconnect when their actual shared owner is rebuilt. Ordinary rule changes and unchanged resource owners retain their connections. Historical role users remain charged to the actual shared generation after the old role is released; cached fenced handles cannot pin retired private roles. Native Shadowsocks TCP without plugins uses the owning adapter's existing salt history and one canonical replay-maintenance owner. Plugins and other unconverted paths retain their compatibility implementations; unsupported native provider/role combinations are still rejected.

Changing a native Direct outbound's dial policy now closes that owner's existing TCP relays before the apply ACK, including explicit source-bound and address-family-only policies. Other unchanged outbound owners remain usable. Native SOCKS5 handshake writes explicitly flush their supplied carrier, matching the existing platform socket behavior, so a buffered Shadowsocks intermediate hop can complete authentication and CONNECT without changing wire frames.

V1 configuration, API/event envelopes and the Engine-only FFI ABI are unchanged; no GUI/panel schema migration is required. Cleanup failure can reject an apply while the last committed revision remains current and affected resources are faulted. A lost response is resolved by querying core_instance_id/config_revision rather than starting a second kernel. This is an internal host implementation, not completion of independent zero-runtime extraction, all protocol roles or device qualification.

### Raw-IP Direct caller closure uses original native receipts

Standalone TCP and DNS service execution now drive their owning component supervision while connecting. WireGuard key rotation selects a new live crypto owner even on the same listen address. Retired packet-to-flow and owned QUIC streams return terminal `BrokenPipe` instead of retryable `Interrupted`, preventing read helpers from spinning after cancellation; actual caller join and transferred-view release remain separate closure requirements. Probe diagnostics classify the original typed establishment error while retaining its outbound/stage metadata. Public configuration and wire identifiers are unchanged.

WireGuard/raw-IP TCP Direct sessions now settle the same controlled carrier registrations after the actual caller Scope join; raw-IP UDP associations use the existing bound Direct provider and retain its matching native/driver/caller completion. Completed covered records can return their quota. Uncovered gateways, DNS work without a controlled root, conflicting owners and incomplete native closes remain Unknown and charged. This does not qualify the remaining resource migrations or non-Direct native roles.

Production Direct decoding now installs the existing controlled stream owner with 4096 native carrier slots, 256 refresh task slots and a five-second retirement budget. An opener with the original tracked Business caller selects it before acquisition; an explicitly selected controlled operation never falls back on failure. Service and untracked calls keep their separate legacy operation and do not establish whole-generation native coverage. Other resourceful cold gates remain closed.

Each raw-IP UDP association has explicit ceilings of 256 logical sessions, 256 native sockets, one pending native open, 16 MiB pending payloads, 1024 candidates per job and 64 policy/network bindings. Native bind fallback has two pre-I/O family attempts and owner start has a five-second deadline. Exhaustion fails through the existing error path; it never switches to an untracked socket. These are finite safety ceilings, not throughput or production sizing claims. Existing bound-provider budget, source-revocation and original-close regressions cover the provider; raw TCP refusal/success and WireGuard inbound interop cover runtime integration.

Same-address listener candidates use replacement preparation; only explicit rollback selects restoration, because linked outbound dependencies can change without changing inbound fields. Whole-batch compensation now carries that explicit restoration mode through listener preparation after failed candidate reservations are physically retired. A controlled bound UDP listener may use kernel routing when neither TUN nor a forced interface is active, without acquiring a hidden route-probe socket. Active TUN and forced-egress checks remain enforced. Regressions cover WireGuard unlink/relink, physical-egress recovery and the original closed-owner transition.

V1 config/API/events and FFI ABI are unchanged. GUI/SDK consumers need no wire migration; embedding applications must await shutdown and retain unconfirmed generations rather than infer closure from cancellation or Drop.

### Cancellation callback panics retain a usable original tree

The workspace preserves tokio-util 0.7.18 with a local cancellation-tree patch. It publishes the actual cancelled nodes and releases ancestor locks before notifying waiters; a panicking waker cannot poison the parent or prevent sibling notifications, and the original first panic resumes after delivery. Task/native closure still requires the original join/provider receipts. Provenance and the exact local change are recorded in `vendor/tokio-util/UPSTREAM.md`; regressions use actual registrar cancellation and the proxy monitor's pending I/O/real task-exit path. No protocol package baseline, V1 wire format or FFI ABI changes.

### Component task observation stays active during start and shutdown

Hosted component task exits now use the original bounded Scope registration and completed queue throughout Proxy startup, reconciliation, Service diagnostics and shutdown. One inline catalog driver consumes actual native joins while lifecycle start or cleanup is suspended. A Critical failure retains the same TaskId, class and original error Arc before revoking that generation and rejecting pending start; cancellation cannot erase that source. Auxiliary failures keep the owning protocol's local semantics: its bounded receiver must retain the actual joined error before the host acknowledges the exit. Successful deliveries do not form a lifetime TaskId history. The ordinary public TaskScope behavior is unchanged; HostedScope adds only a bounded snapshot of native joins still outstanding.

V1 config/API/events and FFI ABI are unchanged; no GUI/SDK migration is needed. Existing zero-resource cold role handles remain valid handles with invocation admission still fenced. Actual task/native starts require the installed host generation, and asynchronous commit paths scan through the same driver. Scope joins and declared lifecycle completion do not prove accepted-user/native graph closure; eligible shared-resource activation additionally requires the RuntimeHost transaction described above. Regressions use the actual HostedScope consumer with pending stream reads, native JoinError identity, Auxiliary receiver acknowledgement, nested leases, cancellation takeover and repeated finite-capacity cycles in `component/tests/lifecycle_scope.rs` and `lifecycle_scope/hosted.rs`; build/runtime qualification is recorded separately.

### Listener replacement uses the single-instance StopOld boundary

Changed listeners now prepare cold operation values, stop every affected old listener and confirm its actual retirement before binding any candidate, including candidates on a different port. Unchanged actual listener owners and existing protocol credential hot-update paths continue to be reused. This removes standby port reservation; a port conflict can therefore appear during the switch after old connections have stopped. Candidate cleanup and recovery use the actual last-good snapshot, including tags already removed from the active map by a cancelled attempt. A recovered listener is a new generation, not the original FD or a restoration of disconnected sessions. Stateful protocol security history must not be silently replaced; an unconfirmed or unsupported recovery remains an explicit failure. Pending native bind owners, their original failures and Unknown outcomes remain retained across cancellation and block further acquisition until resolved.

V1 configuration/API/events and FFI ABI are unchanged; no caller schema migration is required. A controlled listener close receipt does not establish closure of every accepted child socket or completion of all M4 resources. Validation for this change is recorded separately.

### WireGuard 同实际安全状态的 listener 恢复

WireGuard listener 使用原 canonical UDP native owner 与独立 NativeIcmp 声明；资源、原任务及转交用户仍须由实际宿主图确认关闭。冷准备不再取得 linked receiver 或改变运行设备。最后成功 listener 的 opaque 行为持有同一 LiveInboundDevice；宿主确认确切旧实例 terminal 后，恢复与同私钥端口迁移继续使用该真实 crypto owner，保留原重放、握手、计数、cookie/limiter 与认证源状态。候选依赖必须来自真实 BuildNew，未就绪、Unknown 或已退休 linked 资源不能因 Arc 仍在而复活。不同私钥候选使用独立被动状态，弱缓存只随实际 current/pending/recovery owner 存活并清理 dead entries。

配置、wire、API/events 与 FFI ABI 不变，无 GUI/SDK 迁移；恢复不是原 FD 或已断开会话的复活。本条记录 listener/capsule 接线，完整 linked outbound 冷启动与真实图验证独立交付，不能据此宣称整个 M4 完成。回归见 `adapters/wireguard/tests/inbound_state.rs` 与 `adapters/wireguard/inbound/recovery/tests.rs`；保留原 `wireguard_inbound.rs` 的失败候选后状态/业务断言。

Raw-IP 子 native 义务另在原 gateway 前持久登记，并计入真实 TCP4096、UDP association1024、DNS256 名额。未进入 gateway 的 reservation 可确认无 native attempt；进入未受控 gateway 后，future 返回、取消、socket Drop 和真实任务 join 均不能释放其槽位或签发 native Closed，原始失败与未确认记录继续阻止宿主 terminal/恢复。该门禁明确暴露尚待受控 carrier/UDP/DNS 接线的路径，不是兼容性完成或永久 Unsupported 方案；普通 TUN 的既有路径不变。

Raw-IP UDP association 原 future 现在只登记一次到同一实际 listener Scope 的独立 1024 childgroup；父 Scope 声明为该组上限与原 driver 的 checked sum，不借用旧 Direct peer 的 4096 或 DNS256 额度。完成消息只用于旧 association/backoff 元数据，真实 TaskExit 与同原 native owner 收尾仍独立；未受控 gateway 的义务门禁继续保留。普通 TUN 保留原 JoinSet 路径，内部 raw-ip-runtime 显式依赖既有 managed-datagram-runtime，以取得真实 HostPeerBinding/PeerResourceContext，不新增配置字段或默认 grant。

Raw-IP TCP 原连接 future 同样只登记一次到该 listener Scope 的独立 4096 childgroup，父额度按 TCP4096 + UDP1024 + 原 driver1 的 checked sum（5121）声明。原 Session 占位值仍经既有 Engine.prepare_session 获得真实业务身份及完整认证/策略处理后才进入所选 leaf；真实 caller 的 opaque 同槽观察随原 admitted Invocation 传递，停止或实际 joined caller 撤销同请求取消令牌。观察本身不授予 native open，不替换 selected-outbound/current 检查，也不能因任务结束清除 Unaccounted：最终仍需 C provider 的同原 grant/adoption/native Closed 与实际 caller join。

BoundUDP 的同一持久 peer provider 新增 opaque 完成观察：同一个实际 Scope 消费原 peer TaskExit、协议 mapping 清理与原 native owner 显式关闭全部确认后才发布。完成凭据匹配私有 provider origin，不能由相同数值 ID、任务结束、view Drop 或已关闭部分 FD 代造；等待取消与未知结果继续保留原 owner/错误。本观察不授新 open，不清除尚未完整接入的 raw-IP Unaccounted，也不提供推断的生产容量默认值。

显式调用方 BoundDirectBudget 现在可令原 UdpDispatch 的 Direct 首包、后续包、接收与 retire 共用同一实际 PeerResourceContext 下的 BoundUDP provider；原 selected Direct 操作提取同一 current host/source，协议不能自行选择 policy 或替换 generation。原 raw-IP association 在同一实际任务内驱动原 Direct driver，并保留 consumer 与 driver 同时失败的原 typed source。预算全部由调用方明确传入，不从外层 association1024、队列或测试数值造默认；缺省仍不启受控 grant。共享 resolver、其他 UDP 协议 gateway、原 auto bind-failure family fallback 资格和完整 caller-native coverage 仍须独立闭合，不能凭 Direct provider receipt 清除整个 association 的未知义务。

原 listener inline observer 现在并行推进真实 Scope exit 与已 joined child 的协议/native 清理，不等整个 listener 停止才归还已确切关闭的 child 容量。Pending 清理不会阻挡同一 observer 消费其他实际 TaskExit；取消观察保留原 owner 和 receipts，重入先处理已 joined 的原 child。首次实际清理错误在下一 await 前持久保存并撤销准入，Unknown 槽不回收；此处仍不把 TaskExit、body Ready 或空声明当 native Closed。

BoundUDP 新增独立 default-deny 的 typed acquisition attempt 能力；旧 opener 仅投影原错误，不据 diagnostic source 授权重试。原 UDP owner 的私有身份与不可改写 evidence 绑定真实 acquisition outcome、reservation 和原 SourceArc；相同数值 ID、其他 owner 或改写公开诊断字段不能取得 settled 证明。只有原 owner 已结算 KnownNoNative/明确 Closed、同一私有 binding issuer 核对确切 peer/generation，才提供 opaque pre-I/O receipt；Unknown 不提供。该凭据仍须与调用方有限 attempt/current/cancel 检查结合，不能重放已发送业务 payload。

### 候选入站的真实 Ready 确认

配置应用和启动的 listener 成功确认现在等待同一实际实例的 Ready receipt。协议资源 start 和 carrier activation 必须先完成，随后实际 accept/recv loop 首次 poll 到运行态才由宿主该调用点确认；TCP+UDP 和 listener group 必须确认所有实际分支，登记任务本身不是 Ready。就绪前错误、停止和取消不发布候选成功；取消等待保留实际 owner、候选信息与同一 receipt，旧实例的通知不能确认新实例。协议自有就绪预算保持原样，包括 SIP003 TCP 原十秒预算，不新增通用五秒 Ready 超时。

外部停止现在与原 startup/reconcile future 同时受 poll；停止只撤销该准备阶段记录的实际 pre-Ready 候选，并同步拒绝迟到安装，最后成功监听器不加入该候选集合。宿主继续驱动同一个借用事务完成真实清理与补偿，保留原 DNS candidate、任务/Child owner 和关闭收据；停止后最终发布与 ACK 再校验同一阶段，不能把取消等待或 future Drop 当关闭证明。跟踪元数据只弱引用本阶段实际实例，已完成物理关闭或 Ready 的项被回收，阶段结束不保留历史。回归新增真实 pending SIP003 的 startup/reload 停止与 reap，以及未受候选停止影响的真实 last-good TCP listener。

已经接受的配置事务在停止时仍可完成原补偿：只有私有 restore 操作及其同一实际 snapshot 的 ACK 使用独立恢复阶段，继续等待真实 DNS、组件和 listener Ready 后，再调用 application reconciler 恢复最后成功配置。普通候选和直接 Engine reload 不获得此豁免；全局停止和 Business admission 保持关闭。回归保留 `runtime/handle/configuration/tests/owned.rs` 原 application 回滚调用断言，并核对同一原 snapshot 与 Fake-IP 映射恢复。

过渡保守边界：listener owner 在对 Registry 可见之前先标记安装未封口；只有实际任务登记成功或原生预绑定对象已同步留入持久失败槽，才完成该安装阶段。准备阶段关闭后的迟到安装、已安装 owner 的资源准备失败不会再把原 `BoundInbound` 丢在返回栈上。冷态 TCP 叶节点现在把同一原监听器同步移入受控关闭状态，先持久安装唯一 control，随后才释放 accept view；group 逐叶保留实际关闭进度，等待取消和 deadline 不丢原对象、首个原生错误或已取得的关闭收据。真实空 TaskScope 完成仍记零 joined tasks；TCP 显式原生 close 与 Scope 完成都确认后才允许交付该实例的关闭证明。宿主正常阶段取消的原因单独保留，在真实关闭前仍返回同一 Unknown；关闭完整后它属于预期停止，不伪造 TaskFailure。真正准备、任务或原生错误仍持久交给监督；任意 Interrupted 或嵌套任务错误不能冒充宿主私有取消标记。

尚未迁移的 UDP/QUIC 叶节点仍由原槽持有且保持 Unknown，混合 group 的 TCP 关闭不代表这些独立资源已关闭。实际任务登记失败而 submitted future 已被消费的未封口路径仍不能确认关闭。owner 安装前的 adapter prepare、bind reservation 失败，以及普通活动 listener、SIP003 原生监听器交接、QUIC 隐藏 driver 的完整合同仍是独立缺口；后续必须通过同一宿主资源图的 bind lease 接入实际 control，删除原生未确认的永久持有分支，不能据此宣称 M4 完成。回归见 `runtime/inbound_owners/entry/pending_bound/tests.rs` 及 `tests/errors.rs`：真实 production spawn 迟到拒绝、原 TCP 端口关闭及复用、真实 Scope 等待取消、原 Arc source、混合 UDP 保留和监督交付重试。

单个 literal TCP listener 新增薄 `PreparedInboundBind` 桥：适配器投影同一 `ResourceDeclaration::TcpListener`，宿主沿用实际组件分配器和原任务预算，在第一次 listener socket create 前把 native owner 放进 Registry 持久 reservation；成功后仅转移唯一 accept view，promote 沿用同一 owner/ID/watch channel。原 startup 一次及原重试路径的 50 次/10ms 策略显式传给原生 owner，不新增默认额度；只有原生未创建或原 FD 明确关闭的错误可安全重试，Unknown 保留原 source 和占用。部分预绑定 map 丢失、prepare 失败或取消只请求停止，不移除控制权；恢复和全局停止必须先实际关闭并同步交付原 terminal，再允许新配置批次。reservation 只容纳一个实际配置的 tag 集合，配置身份为 Weak，无无限失败历史。全局停止在快照前线性化关闭 reserve/promote，重新打开要求 active/reserved 均已确认并移除。

此桥首切只覆盖声明的外层 TCP 原 FD，不等于所有 native/File grant：适配器既有证书、key/OCSP 文件读取、已接受载体/会话、共享池、Direct combined UDP、SS/SIP003 监听器交接及 QUIC driver 仍须各自迁移。未选择该能力的旧路径仍是明确旧边界；已选择后的 bind/prepare 错误不允许回退旧 binder。桥不新增独立 Manifest、静态资源 ID 或永久执行器，typed inbound factory 接管后删除。回归 `runtime/inbound_owners/bind/tests.rs` 与 `tests/retirement.rs` 覆盖原 FD、实际注册任务 I/O pending 的 join 取消、部分预留、原 source 交付重试及关闭门禁；不据此宣称整个 M4 完成。

wire、配置 schema 及调用方式不变，无 GUI/SDK 迁移步骤；原调用方可能更晚收到成功，实际初始化失败会进入原补偿路径。此确认描述监听循环已进入运行态，不代替已转交会话、原生 FD 或整个 M4 资源关闭证明。回归见 `runtime/inbound_owners/entry/readiness/tests.rs` 的真实 TCP/UDP pending、取消和原 TaskExit source，以及 `runtime/orchestration/tests/inbound_ready.rs` 的实际 SIP003 Child、超过五秒仍 pending 的初始化、真实 ACK 和明确 reap。

### 启动期间的实际配置代次一致性

宿主先订阅实际 reload 通知，再捕获一次 Engine snapshot；本次启动的 DNS candidate 准备/真实资源退休、组件 start/commit、listener 与服务均使用该同一 snapshot 的配置。启动 await 期间的后续公开 Engine reload 留待原 bridge 逐次 reconcile，不能把后来读取的配置提交到先前启动的组件。启动前已完成 Engine reload 也从捕获的实际配置建立 DNS 与组件。wire 与配置 schema 不变；公开 Engine reload / probe 调用方式不需要迁移。回归保留 `automatic_urltest_rebuilds_runtime_across_large_and_small_reloads`，并新增 `runtime/orchestration/tests/startup_snapshot.rs` 的真实 UDP DNS/HTTP 流量与同一 plan Arc 验证。

### HTTP forward 消息的宿主身份

HTTP forward 请求现在向宿主交付目的地与规范化 wire 元数据，不先制造协议 Session。原消息执行器为每条实际消息签发一个真实身份，继续使用既有准入、头/体改写、redirect、upgrade、取消与流量统计路径。旧 Rust `HttpForwardRequest` 访问器和 `into_parts` 保留在显式兼容包装中。

V1 配置/API/events、wire 响应及 FFI ABI 不变，无 GUI/SDK 迁移。回归见 `protocols/http/tests/inbound.rs` 及 `crates/proxy/tests/http/standard_inbound.rs`；实际验证结果独立记录。

### Shadowsocks 普通 TCP 标准请求移交

普通 SS TCP 入站在原协议解析、用户快照认证及同一 replay authority 检查完成后，把真实 Destination、完整 SessionAuth 和原加密流移交宿主标准 Stream 入口，由宿主唯一分配业务身份。plain/stream、旧 AEAD、SIP022 及 SIP023 EIH 共用此路径；原 salt、nonce、首包剩余明文、响应绑定、跨 acceptor clone 的 replay 保留与容量拒绝规则不变。协议不新增成功响应或提前 flush，SIP003 子进程 owner、UDP 及 listener 资源路径不变。

Rust 新增可选 `accept_stream_facts`；原返回 Session 的 `accept_stream`、公开 `ShadowsocksAccept` 字段及显式 response-salt 构造 API 保持兼容。V1 配置/API/event 与 FFI ABI 无变化，GUI/SDK 无迁移步骤。回归位于 `crates/proxy/tests/shadowsocks_inbound.rs` 和 `protocols/shadowsocks/tests/inbound/facts.rs`；本条记录实现，不代表完整 RuntimeHost 或原生资源关闭资格已通过。

### 冷态公开 outbound 诊断的 Service 生命周期

`ProxyHandle::new` / CLI / FFI 的独立 `diagnostics.probe_outbound` 继续支持尚未运行 listener 的宿主。调用入口显式把冷态探测接受到已有有限宿主任务及配置串行锁，安装并启动实际临时 component plan，仅授予 Service preparing 权限；探测完成后确认该 plan 的实际组件任务/声明资源关闭，全程不发布 Business。调用方取消不再遗弃已接受的组件维护，实际探测仍受原有超时预算限制。冷态维护串行，运行中探测继续使用原有并发上限与实际 runtime owner。

wire、结果码、策略/健康中立性与配置字段不变，无 GUI/SDK 迁移步骤。组件关闭不冒称转交给旧 Stream facade 的全部 native FD 已有关闭收据，该后续 I/O 迁移仍独立。回归保留 `crates/proxy/tests/probe_outbound_diagnostics.rs` 原公开行为断言，并补 `runtime/handle/command/diagnostics/maintenance/tests.rs` 的真实 HTTP pending、取消、Business 拒绝及实际组件关闭验证。


### 入站故障的物理关闭与恢复

入站故障不再把已完成的实际任务 join 和原生资源关闭永久视为未确认。宿主保留原实例的任务 ID、类别与原始错误，只有实际物理关闭证明完成、错误同步交付监督及已有 endpoint 健康记录后，才消费该实例收据并允许新一代替换；取消或交付失败保留原 owner 和同一收据供重试。候选替换遇到旧实例故障仍被拒绝，现有补偿路径从最后成功配置重新建立实例。未确认或 Unknown 的资源继续阻止替换。

此项影响配置更新、停止及内部 listener 监督，无配置字段或 API wire 标识变化，无 GUI/SDK 迁移步骤。普通 Direct listener 没有新增 endpoint 状态模型；候选 listener 的 Ready 确认由上述实际监听循环收据独立约束。回归位于 `runtime/inbound_owners/entry/tests/peer_resource/recovery.rs`（真实任务 panic、UDP close、取消、交付失败与重放）及 `runtime/orchestration/tests/inbound_recovery.rs`（真实 listener/UDP 流量与最后成功配置恢复）。

### Native Stream component integration

- HTTP and mixed CONNECT now pass protocol-owned destination facts into the host's standard accepted Stream handoff. The host mints one sealed business identity and retains the existing admission/routing/accounting/half-close pipeline. Protocol-owned replies preserve the established 200/403/502 wire and original carrier failure sources. Rust `http/runtime` gates that reply's Tokio dependencies; default parsing stays runtime independent and the legacy request API remains available. Forward HTTP messages retain the existing executor. V1 config/API/events and FFI ABI are unchanged; regressions live in `protocols/http/tests/component/inbound.rs` and `crates/proxy/tests/http/standard_inbound.rs`. This entry records implementation; validation results are recorded separately.

- Rust `InboundCarrierPlan` now supplies `owner() -> Box<dyn DynResourceLifecycle>` sharing the actual protocol state; the host must retain and start that owner before activation. Dropping activation/completion is no cleanup confirmation. SS inbound plugin activation installs its real Child before readiness can suspend; cancellation requests termination while the separate owner retains the Child for deadline-bound reaping. The report covers the direct child only. Native process grants, socket/task joins and host replacement require their actual host integration; V1 configuration/API and FFI ABI are unchanged.
- UDP peer 资源关闭（开发期宿主接线）：原有每 listener 4096 个 peer 名额现在覆盖准备、活动及退役阶段；首切每个真实 peer 最多登记一个冷态子资源，不增加任务或 socket 默认额度。宿主独立分配资源 ID 和 association ID，在资源 start 首次 await 前持久保存 owner。原 Scope 的真实 TaskExit 与原生资源明确关闭均确认后才回收名额；取消清理等待仍保留同 owner，Unknown/原始故障阻止新增。未支持的动态 grant/路由继续保留原明确边界，本条不宣称所有 UDP/RuntimeHost M4 已迁移。wire/config 无变化，GUI/SDK 无迁移；回归见 `runtime/inbound_owners/entry/tests/peer_resource.rs`。

- Native DNS detour connections now return the actual successful Service chain's carrier binding. It retains typed roles, endpoints, dial/network facts, observable host admission and only that branch's captured selector/URLTest state; it retains no Engine or configuration snapshot. Reuse and revocation checks are read-only and never advance load-balance scheduling. The existing pool driver must consume revocation and explicitly confirm its users/I/O before replacing the connection; the receipt itself does not close transferred I/O. Legacy paths, ambiguous aliases and graph expansions beyond the actual configured graph budget return no reuse binding. Additional resourceful component bootstrap and the full RuntimeHost migration remain pending.
- Direct inbound UDP peers now register in the listener's persistent actual TaskScope using the existing 4096-peer bound plus its outer driver. The host dispatches actual joined receipts individually, so cancellation of an observer or a primary driver panic retains pending peer I/O for explicit shutdown/retry. Successful peer exits reclaim their IDs after supervision; failed IDs/classes/original sources remain bounded and stop admission. This confirms registered task ownership and does not substitute for logical-session control or final datagram-controller I/O retirement.
- DNS reuse proof on configuration apply covers static native prefixes only. Any reachable selector, URLTest or load-balance group is conservatively affected without re-running its selection. Within one configuration, native DoH reuse additionally checks the actual successful carrier binding and observes its revocation; unknown legacy or ambiguous bindings are not reused. Configuration-apply owner comparison alone is not a carrier identity.
- Acknowledged configuration and endpoint transactions now confirm retirement of affected persistent DNS backends before publishing the exact prepared backend map. Reuse checks the complete selected native prefix's actual owners and order, including fallback candidates; unavailable legacy identities conservatively retire the backend. Interrupted/failed retirement retains the actual transport owners, and recovery prepares fresh backends for previously closed pools. An already accepted task retains compensation ownership during host stop while Business admission stays closed. Resourceful component bootstrap through a staged DNS map remains pending; resourceful production factories are still rejected. V1 configuration/API/events and FFI ABI are unchanged.
- Rust `ResourceDeclaration` adds `Process { program, max_starts }`; exhaustive matches must handle it. `ResourceAccess::spawn_process(ProcessRequest)` defaults to denial and returns a native Child synchronously. The actual component slot grants only declared executables and finite per-generation starts during lifecycle start; build, expired or revoked access cannot spawn. Arguments/environment remain protocol-owned and debug-redacted. Platform Tokio explicitly enables native process support. SS exposes a roleless PluginFactory using the original adapter plan, rejects legacy-child adoption and registers its actual monitor; explicit shutdown reaps the direct child. Production resourceful activation, descendant/I/O containment and RuntimeHost replacement remain pending. V1 configuration/API/events and FFI ABI are unchanged.
- Rust hosts constructing `BuildContext` must provide `dependencies: Arc<[ComponentInstanceId]>`, resolved from their validated component graph; use an empty slice for descriptors without dependencies. `ComponentInstanceId` identifies a component and resource generation without claiming a callable role. `BuildContext::instance/dependency` expose typed identities only. The erased build boundary checks declared dependency identities before factory construction; the actual catalog supplies their selected generations. Existing V1 configuration/API/events and FFI ABI remain unchanged; current-generation admission and confirmed resource replacement remain host responsibilities.
- Rust hosts can retain `SharedResourceIdentities` across cold passes within the same allocator and compiled assembly. Unchanged canonical resources keep their actual IDs; removed entries are omitted, so re-adding allocates a new ID. The index contains no previous recipes or factories and does not imply protocol cache or security-history reclamation. Actual component plans propagate dependency-generation changes transitively, increment each affected consumer once, and reuse unchanged owners. Resourceful production activation and confirmed host replacement remain pending.
- Rust registration can request canonical roleless resources through `ResourcePreparation`, using the actual host allocator and the owning factory's typed Options. Shared identities require equal complete descriptions within one assembly namespace; preparation errors invalidate the entire pass. Neutral `ComponentRecipe` uses the same role/identity validation and persistent lifecycle owner as protocol recipes, without invented capability descriptors. Existing production catalog activation and V1/FFI contracts are unchanged; generation propagation and host replacement transactions remain pending.
- Cold component plans reject unknown/duplicate dependency identities and cycles before building resources, then start in dependency order and invoke protocol cleanup in reverse order. These checks do not activate resourceful factories or replace host confirmation of affected sessions, shared I/O and recovery.
- Once a SIP003 outbound Child exists, failed or interrupted readiness is terminal for that cached plan. The Child is installed before readiness can suspend, and cancellation requests termination while retaining its handle. Rust integrations can obtain `ShadowsocksPluginResource` from the actual adapter state and call deadline-bound shutdown; only a reaped child produces `PluginTermination::Exited`. Timeout/interruption retains ownership for retry. Errors before Child creation still return their original cause. Resourceful production activation and RuntimeHost replacement transactions remain pending.
- Rust integrations can prepare a roleless Shadowsocks replay-maintenance component from the existing adapter-scoped salt pool. It declares one registered critical task and retains actual worker ownership across interrupted startup; a replacement cannot claim the pool until the old worker exits. Salt history, the 61-second security window and full-capacity rejection remain unchanged. Production resourceful-factory activation still awaits shared-resource host transactions.
- SIP003 TCP startup probes verify the actual local/peer endpoint pair and recheck child status before reporting Ready. A Linux socket can connect to itself without a listener; that connection no longer confirms plugin readiness. The original ten-second startup budget and SIP003u UDP readiness behavior remain unchanged, and startup failure still returns an error without direct fallback.
- Rust integrations can bind `OutboundHealthObservation` to a selected configuration generation without retaining its snapshot or Engine. Retired observations cannot change current health, while current failures preserve immediate URLTest selection and events. Compiled component factories retain the table assembled with their capability adapters so later protocol resource owners share one actual state.
- Prepared Shadowsocks TCP settings expose `establish_tcp_to` for destination facts without a business Session. The existing Session API and destination API use the same protocol framing, crypto and replay guards; production Shadowsocks shared-resource migration remains pending.
- Rust component factories now declare `ComponentSpec::task_limit: Option<NonZeroUsize>`; `None` grants no internal tasks. Interrupted start retains the installed owner, protocol cleanup and registered driver shutdown progress together, and interrupted task cleanup retains already collected exit IDs and original failures for retry. Direct/SOCKS5 still declare no internal tasks; this does not change public wire configuration or the FFI ABI.
- Ordinary Direct and SOCKS5 business streams now use cold-built component roles while retaining V1 configuration, API/event envelopes and existing FFI ABI. SOCKS5 retains protocol-owned credential validation and framing; existing rejection messages, stages and endpoints are covered by direct comparison tests. Internal DNS/UDP and mixed legacy relay migrations remain in progress.
- Rust runtime integrations must handle the explicit Service request identity and use `Some(existing_deadline)` for an existing absolute OpenContext/CarrierContext deadline. `None` retains native operation budgets; ordinary business connects retain existing DNS and per-candidate socket timers. Resource start/close/accept/handshake deadlines remain explicit.
- Native SOCKS5 fallback proceeds only when no CONNECT request has been submitted on an empty root prefix. Partial submission, an executed prefix or an unconfirmed request stops replay. Local cancellation, revocation and stale local plans remain neutral to remote health.
- Relay chains whose network nodes all expose native Stream roles now compose strictly shorter, endpoint-bound prefixes through those roles. They retain actual business/component identities, original named-node wire targets, per-hop Outer observation and existing relay Flow counters. Mixed chains retain their existing executor pending migration; revoked roles cannot fall back to a legacy claim.
- The Hysteria byte-stream carrier keeps at least two packets of congestion window at small bandwidth-delay products, matching Quinn's full-packet send reservation. QUIC close-only packets bypass the data congestion/pacing gate as required by RFC 9002 section 7.2, so queued application frames cannot strand CONNECTION_CLOSE. Existing authentication, negotiated rates, payload/FIN assertions and deadlines remain unchanged; both failure mechanisms have captured negative regressions.
- Browser Dialer retirement now reports `io::ErrorKind::ConnectionAborted` with the existing message. Permanent retirement must terminate byte I/O; returning `Interrupted` let retrying I/O helpers spin inside one poll. Existing lifecycle, reuse, peer-close and deadline checks remain.
- HTTP/1 XHTTP packet upload ownership retains existing request, byte and queue budgets and deadlines, and yields after bounded admission handoff so the consumer can progress before the next pipelined request. The receipt remains bounded ownership acknowledgment. The separate pinned reference-client byte-count qualification issue remains outside those negative/positive regressions.

### Host Wintun activation and XHTTP upload receipts

- Existing host-owned Wintun adapters validate their configured addresses and MTU before opening an exclusive packet session, then wait for Preferred address state on the activated link. A dormant Deprecated address is not treated as ready; duplicate, invalid and expired addresses remain errors. Host addresses, routes and MTU are never modified.
- XHTTP HTTP/1 packet uploads acknowledge completely received, validated and byte-budgeted ownership before waiting for ingress queue capacity. This allows a reused upload connection to deliver a missing sequence instead of waiting for a receipt that depends on that sequence. The admission task retains its request permit, payload reservation and deadline; receipt does not mean business delivery. Queue and listener budgets, duplicate rejection, cancellation and HTTP/2/3 admission backpressure remain enforced. No configuration or public API fields change.

### Shared raw-IP listener egress

- Native shared raw-IP listeners apply the current physical-egress selection at the datagram send boundary. Their outer packets no longer rely on being recaptured and routed through TUN as business flows. Explicit outer proxy carriers keep their existing transport ownership.
- Per-message interface hints preserve the listener's source port and receive binding. Route hints are bounded and expire after one second or immediately on egress generation changes; unavailable physical egress and failed interface hints do not fall back to an unbound send. Linux firewall marks accompany the individual datagram. No configuration or API fields change. On macOS, specifically addressed IPv4 listeners use a synchronous, checked temporary interface scope instead of IP_PKTINFO, preserving their configured receive address and restoring the previous interface scope before returning to the executor. Send or binding errors never trigger an unbound retry.

### DoH connection recovery after network changes

- DoH HTTP/2 pool identity now includes the existing physical-egress generation for native and detoured queries. Connections prepared before a network change cannot enter the current pool or send a new DNS request afterwards, even when the physical interface name remains unchanged.
- Failed or cancelled exchanges, including cancellation by the configured backend deadline, retire only their own connection. A delayed cancellation cannot evict a replacement connection. Healthy connection reuse, native platform binding, explicit detours, DNS dispatch, fallback selection and query deadlines retain their existing contracts; this does not introduce automatic query replay or new configuration fields.

### Connector reload recovery and sample delivery

- Tokio 最低版本声明为 1.53.3，Unix TUN 与路由监测使用对应的注册接口，保持描述符直到注销后再关闭；macOS 接收宿主描述符时继续保留其拥有关系。V1 配置、控制面及 TUN 路由语义不变。

- In-process dispatcher replacement retains an instance-qualified replay cursor and its bounded volatile delivery state. Missing retained history is reported through existing replay-gap status. This is not crash recovery without an outbox; receivers still deduplicate at-least-once delivery.
- Newly admitted `flow.updated`, `stats.sampled`, `stats.scopes_sampled`, `stats.host_interfaces_sampled`, and `endpoint.stats_sampled` are best-effort samples and do not enter the outbox. Samples already persisted by older versions retain their delivery/ACK obligation. Lifecycle facts, `stats.reset`, business usage and quota state are preserved.
- The source bridge stops receiving while preceding events cannot be admitted. `api.dispatcher.source_queue_max_bytes` defaults to 8 MiB of serialized event bytes, alongside the existing count limit (`replay_batch_size`). Reservations follow live events until sink admission. One existing oversized event may reserve the whole byte budget and enter alone; one event waiting for admission and a single replay/bootstrap event are additional bounds. This is not a heap/RSS ceiling, nor a byte budget for pending/in-flight delivery copies; those remain separately managed. Replay processes one owned event at a time. No existing durable delivery is deleted to enforce these limits.
- `api.dispatcher.max_in_memory_delivery_bytes` adds a 16 MiB default serialized-byte charge for the combined queued, retry/ACK-retry and in-flight delivery working set (valid 1..=256 MiB). The existing count limit remains independent. Durable entries beyond the budget stay indexed on disk. An older entry waiting for byte room pauses additional live working-set admission so continuous smaller events cannot starve it; volatile facts apply source backpressure. One oversized event is admitted only when the working set is empty. Lowering a reload budget retains inherited volatile facts and stops additional admission until they drain; it never acknowledges or deletes durable obligations.
- `sinks.delivery_buffer` optionally reports the shared dispatcher `byte_budget`, `reserved_bytes` and `over_budget` state, repeated per sink and not summable. Live charges measure event serialization; recovered charges conservatively include the journal frame. Shared fan-out obligations are charged separately. Carrier bodies, decoding scratch, source buffers, one prepared input, journal indexes and other runtime memory are separate: this is not an RSS limit. Oversized events and inherited state can exceed the configured charge. The application status projection retains its existing refresh interval.
- Connector workers and asynchronous sinks share immutable event ownership rather than cloning payloads for each handoff. A differing sink `source_id` still materializes a sink-specific event for compatibility; those copies are charged independently once queued. Only the current prepared input is cached during admission retries, avoiding repeated payload copies; reload invalidates that preparation for the new sink settings. Durable paging caches only the last candidate frame length (invalidated on compaction) to avoid rescanning a large record on every admission poll, checks lengths before decoding and does not retain whole encoded frames. Journal/webhook encoding pre-sizes scratch to avoid geometric Vec growth; JSONL delivery streams through a small I/O buffer instead of materializing a complete frame, and failed writes are not retried by buffer drop. JSON decoding and carrier encoding still require bounded-by-record scratch; this is not a zero-copy or arbitrary-size-event memory guarantee. Journal index metadata uses the disk-backed derived index described below.
- Outbox recovery, inspection, paging and compaction now use an exact disk-backed derived index instead of retaining two full Rust maps of pending identities. JSONL remains the only persistent source of delivery/ACK truth; its format and existing pending obligations are unchanged. Index tables contain identity/offset/count metadata only, not event payloads. SQLite is bundled only with the optional `event-dispatcher` feature; basic metering and querying remain independent of Connector. Each scratch connection targets a 256 KiB page cache with spill enabled and memory mapping disabled. Recovery/index construction commits at most 128 journal operations per batch; paging iterates the offset index without collecting all identities. Compaction temporarily uses two small page caches and streams frames into the replacement journal, preserving latest-offset order, all unconfirmed identities, payloads, attempts and ACKs.
- Derived indexes use private scratch files in the operating system temporary directory, including on Android where SQLite's anonymous temporary databases would otherwise be forced into memory. Deployments should place the OS temporary directory (for example via TMPDIR) on disk-backed storage when memory pressure matters; tmpfs charges remain system/cgroup memory. This trades RAM for disk I/O and temporary disk capacity proportional to pending metadata; it is not an RSS cap, a disk quota, or constant-cost recovery. Caches, the largest individual identity/frame scratch, configured-sink status projections and SQLite internals still consume memory; OS file cache is separate. Normal close removes scratch files; after abrupt termination leftover private scratch directories are disposable under the OS temporary-file cleanup policy, never a recovery source. Read-only preflight requires temporary storage but does not modify the inspected journal. Scratch allocation, full-disk or index-write failures are reported as index failures, never as journal corruption or successful delivery. The optional Rust Connector API adds `ConnectorError::OutboxIndex`; exhaustive matches must handle it, while control-plane envelopes/configuration stay unchanged. After a durable append whose index update fails, paging/status refuse stale offsets and the next persistence/ACK retry rebuilds the index from JSONL. No pending event is dropped to satisfy memory limits, and Engine cumulative meters, business usage and quotas are unaffected.
- Connector records are notification/delivery state, not authoritative cumulative traffic counters. Dropped/evicted samples do not decrement Engine counters, business usage or quotas. Consumers recover cumulative observations by queries, checking core instance and statistics epoch; replay gaps cannot restore per-flow detail absent from retained history. Cross-restart billing durability is not implied by in-memory statistics or a best-effort subscription.
- `sinks` query adds optional `source_buffer` admission gauges: channel capacity, byte budget, current reservations, high-water values, waiting event bytes, oversized admission count and pause state. These describe the shared dispatcher source, are repeated per sink and must not be summed. They exclude replay/handoff payloads and delivery copies, are read independently and reset with dispatcher replacement. `reserved_bytes` is budget charge, not RSS; oversized admission charges the whole budget. Missing fields mean unavailable on older cores or synchronous sinks.
- Single-file ordinary log rotation (`max_files=1`) now replaces the active file at its size boundary. Rotation errors propagate without resetting length accounting. One oversized write/event remains intact and rotates before the following record. Outbox retention is unchanged.
- Engine-generated opaque event IDs include an instance-local identity ordinal, preventing same-millisecond facts from colliding in durable deduplication. Identity allocation is separate from published sequence, so subscription snapshots and prepared completion facts create no replay gaps. Persisted IDs and caller-provided external IDs remain unchanged; consumers must treat IDs as opaque.

### Connector 持久化预检与配置热更新

- 原事件网络及初始规则下载 Scope 现在同时受既有 `runtime.component_total_max_tasks` 的同 Host 总额度与 `event_network_max_tasks` 的本地额度约束；不新增导出字段或执行器。待启动、运行及尚未实际收取 join/ACK 的任务继续计额，额度不足先拒绝新任务，不驱逐已有任务。

- `api.dispatcher.max_worker_tasks` 与 `max_open_originals` 是可选的每 dispatcher 原任务及文件/锁、SQLite-with-scratch 原件上限。省略时不增加导出字段，有限默认值按实际固定 sink/provider 布局适配；显式值必须容纳既有接收者、源线程及一个发布/压缩进展位置。准入先于启动/打开，取消不退还运行中任务额度，未归还视图、未知获取及失败关闭继续占额。真实 join 与原件关闭分别确认；原有 ACK、事件身份、持久投递、配置回滚和计量保持。网络载体继续使用 `runtime.event_network_*` 的实际 owner，两个字段不是进程 RSS 或全内核总额度。

- `zero connector state`、outbox 启动回放、dead-letter 和配额状态检查改为流式读取。预检只检查打开文件时的快照，不申请持久化写锁、不修复文件，也不改变运行中的内核；日志格式及 API/event V1 标识保持不变。
- outbox 在 PUT、ACK 和启动时检查历史压缩阈值，保留每个未确认事件的最新完整记录、payload 和重试状态。真正未投递的事件不会因压缩被删除；空间不足时保留原日志并延迟压缩。
- 配置热更新只重建实际变化的应用组件。仅修改代理设置时保留 dispatcher、状态监视器和未变化的 hook；需要重建 dispatcher 时取消已有 outbox 副本的在途请求，保留持久化事实供恢复，丢弃临时采样。没有 outbox 的生命周期事实仍须完成投递；接收端继续按既有事件身份幂等处理可能的重投。

### Direct dial 与 IPv6 监听（v0.0.3）

- `OutboundConfig.dial` 新增可选 `address_family`（`auto` / `only_ipv4` / `only_ipv6`）、`interface` 和 `source_ip`。省略与默认值保持旧行为；非默认策略首期仅用于 Direct TCP/UDP。接口与源地址必须存在且归属相符，启动/重载准备与实际拨号均校验；失败不能撤销约束重试。
- `direct_outbound_dial_policy_v1` 表示此能力。原始 PacketSink 与 ICMP 不支持非默认 dial；`auto` 的 TCP/UDP 转为受限 Flow。既有 TCP 保留旧策略，仅策略变更的 Direct UDP 失效重建，期间允许短暂丢包。
- 业务 DNS 的严格族覆盖仅作用于所选 Direct 解析，不改变全局 DNS 上游 socket、Node 或控制面默认值。System resolver 只保证候选过滤与实际拨号族。
- 监听 IP 使用结构化端点；合法裸/括号 IPv6 归一化。`::` 是否接受 IPv4 保留 OS 默认，不保证跨平台 dual-stack，也不保证双 wildcard 同端口共存。
- 进程内 Rust 集成：`OutboundConfig` 字面量添加 `dial: Default::default()`；`ResolvedLeafOutbound::Direct` 添加 `dial_policy` 与 `dial_generation`，只匹配 tag 的模式使用 `..`。wire API/event V1 标识不变。
- 内部边界遵守 [工程约束](../AGENTS.md)，对应测试契约随源码维护。

<!-- Record implemented but unsealed compatibility changes here. -->

- VMess `cipher: zero` 现采用 Xray 标准的 NONE（0x05）、无 ChunkStream body 语义。此前使用 Zero 私有 0x06 格式的节点必须将配置显式改为 `cipher: zero-plus`，并协调两端升级；不保留含糊别名。标准 `zero` 与私有 `zero-plus` 不可互换。

### VMess ordinary TCP host identity

VMess 普通 TCP 入站现在交付已认证的协议目的地与完整认证事实，由宿主签发一个真实业务身份并进入既有准入、路由、统计、限速和半关闭执行器。原 AuthID replay 状态、单次响应头和 AEAD/body codec 不变；UDP/Mux 与旧公开 Rust Session API 保留显式兼容路径。V1 配置、API、events 与 FFI ABI 不变，无 GUI/SDK 迁移；实际 TLS wire、全认证 sidecar、唯一身份、拒绝与 replay 回归位于 `crates/proxy/tests/vmess_inbound.rs`、`protocols/vmess/tests/auth/mod.rs`。此条记录实现，不代替冻结源码测试结果。

- Hosted task owners can defer Scope callbacks across an enclosing synchronous
  host lock with `HostedScope::defer_callbacks`. Actual witness notifications and
  native wake callbacks run after that lock is released; accepted exits retain
  their original capacity charge until deferred notifications finish. The
  catalog's inline driver now owns its external wake target, while retained
  monitors keep only weak relay metadata. These are task-delivery guarantees,
  not native I/O or transferred-user closure evidence.

- `TaskRegistrar::scope_identity` supplies opaque weak `TaskScopeIdentity`
  metadata for exact host/provider scope matching. Its `registration_open` check
  reports only original registration admission, without polling tasks, delivering
  exits, retaining a Scope or claiming resource/user closure.

- `ResourceAccess::register_controlled_carrier` is a default-deny Rust-only
  registration hook for the sole declared physical owner, actual declaration
  ordinal and host TaskRegistrar. HostResources requires the actual component
  generation and scope before supporting it. The exact owner/fence binding does
  not provide business admission or transferred-user completion; missing users
  retain an actual unfinished cleanup obligation. V1 config and FFI are unchanged.

- Internal replacement terminal publication runs outside its state lock. A
  receiver rejection before acceptance permits retry with the same terminal;
  callback panic retains an unknown publication outcome, its original owners
  and fault source, and blocks automatic redelivery. Physical declared closure
  and successful fault handoff remain distinct facts.

- TokioSocket can carry the same unique accepted TCP byte view while the
  listener entry retains the sole native control. Its Rust `into_inner` and
  `into_controlled` conversions, and `ControlledTcpStream::new`, are now fallible:
  a controlled accepted facade returns itself intact instead of extracting its
  original FD or creating another owner. Ordinary native callers explicitly
  unwrap the successful conversion. Metadata, effective addresses, peek and I/O
  observation preserve the same stream; no V1/FFI/default activation changes.

- An installed inbound driver now explicitly retires its same prebound native
  TCP/UDP listener after startup/work returns or panics. The original resource
  owner retains native receipts and cleanup faults before that task exits; the
  original Scope still must consume its real exit and child/user cleanup remains
  separate. Cancelling an orchestration observer requests stop without leaving
  the healthy native listener open indefinitely or claiming a shutdown ACK.

- `TaskRegistrar::downgrade` issues sealed `WeakTaskRegistrar` registration
  authority. It upgrades only during `spawn`/`spawn_tracked`, preserving the
  original scope's admission, allocator, budget and exit receipts, and rejects
  expired owners as closing. Retained task futures can hold this authority
  without retaining their own Scope; weak identity metadata cannot mint it.

- Hosted ancillary UDP acquisition now uses the canonical `MetadataDatagram`
  declaration ordinal, exact literal source, complete explicit metadata limits,
  finite bind-attempt ceiling and the installed instance's actual task-scope
  identity. The host installs the same main/probe native owner before creation
  and retains native controls when granting unique RX, bounded TX and unique
  observation authority. This is separate from plain UDP listener permission.
  Main/probe native-close evidence and original acquisition/close errors survive
  retry independently. Provider callbacks run outside HostState/cleanup locks;
  reentrant access to a busy original returns pending/busy rather than blocking.
  Canonical metadata coverage remains `Unaccounted` until the actual transferred
  users and QUIC driver graph are integrated. No default budget, production
  activation, outbound interface/dial-policy support, or full graph closure is
  implied by this host grant.

- Logical Datagram retirement keeps the original controller in its existing
  bounded entry independently of the borrowed close future. The existing
  waiter remains the only consumer; cancellation and protocol-future polling
  run outside owner/entry metadata locks. I/O receives an internal weak wake
  relay, while the actual drive future owns the caller wake target. Synchronous
  wake, last-Waker Drop and protocol callbacks therefore do not retain a caller
  task through the retirement owner or run under its parent locks. A cancelled
  wait restores the same future; a panicked poll propagates the original panic
  and keeps the controller/entry unconfirmed rather than repolling a poisoned
  protocol future or refunding capacity. Completed controllers are dropped
  outside metadata locks before their retained receipts and admission credit
  are released. This retirement change adds no background cleanup task and does
  not prove accepted-user closure. Listener observer retention is handled below.

### Interrupted listener Scope observation

- Orchestration borrows the registry's single original listener-observer JoinSet.
  Cancellation and cleanup timeout return that same set and its actual join
  handles to the registry instead of aborting the remaining Scope consumers.
  A concurrent orchestration lease is rejected. Recovery drains the interrupted
  generation's results and confirms its retained owners before preparing or
  binding new listeners; its errors never consume the new expected-exit count.
- The original production observer continues consuming its actual Scope after
  the primary driver exits. Critical first faults and unexpected successful
  driver exits can still notify the live supervisor through the same instance's
  bounded existing error disposition while remaining children are joining.
  This adds no task, Scope, task-ID registry, detached handle or cleanup actor.
- The persistent JoinSet stores internal weak-target Wakers. The actual borrowed
  join future owns the external Waker; retarget/cancellation and synchronous
  callbacks occur outside the registry parking lock and Tokio join polling.
- Actual all-task joins, native main/probe/listener closure and transferred-user
  closure remain distinct obligations. Parking or dropping an orchestration,
  an observer result, and Scope completion do not acknowledge native/user I/O
  closure or enable resourceful production factories. Proxy/registry destruction
  still drops its owned handles without manufacturing close confirmation.

### Weak original Scope collaboration

- `WeakTaskRegistrar::scope_identity()` copies only the original weak identity.
  `defer_callbacks()` returns the existing original relay's short parent guard
  after releasing its temporary Scope upgrade; an expired owner returns `None`.
  The guard retains no Scope, caller Waker, registration or I/O authority.
  Create it outside enclosing owner/resource locks and drop it after unlocking.
  Neither method changes admission, task budgets, receipt ACK or closure proof.

- Listener-observer parking additionally retains the current generation's
  `needs_retirement` bit independently of JoinSet length and error consumption.
  Startup marks it before preparation; actual registry install/reservation marks
  it before publishing an owner or native bind capability. Empty Scope/observer
  completion and forwarding a fault cannot clear it. Recovery clears the bit
  only after original handle drain and successful actual owner cleanup/source
  publication, with same-registry/no-pending-owner postconditions serialized
  against owner insertion. This bit is not native or transferred-user proof.

- `WeakTaskRegistrar::cancellation()` temporarily borrows the same original
  registrar and returns its existing one-way child cancellation token, or `None`
  after owner expiry. Actual Scope stop propagates to it; cancelling that child
  cannot cancel the Scope or siblings. It retains no Scope/runtime/task owner and
  grants no registration, native authority, join or closure acknowledgement.

### Controlled carrier native-only settlement (library)

- `CarrierAdoption::retire_native` returns an opaque native-stage settlement from
  the original control only after its physical view returns and registered
  transport/auxiliary tasks actually join. It does not wait for the external
  caller's own join, release its logical user lease, remove the charged slot,
  or issue whole-user/generation completion. Existing retire/shutdown remain full
  confirmation paths; original successful native reports are consumed there once.
- This adds no Root service or Business authority, production activation, schema
  or default budget. The real host issuer and separate user graph remain required.

### Original peer join observation without graph retention

- `HostPeerJoinObserver` shares the existing peer's sole registration/join cell;
  it does not copy a task registry, allocate identities or construct exits. Its
  read-only view retains the original `JoinedPeer`/witness/source after Binding
  removal without retaining Binding, peer group, Registry, runtime, resource
  owner or cancellation authority. Only the original Scope's actual exit
  dispatch can write that cell. This view proves neither response-task joins
  nor native/transferred-user closure.

### Original UDP response Set retirement

- A real peer binding retains at most its dispatcher's one original response
  JoinSet owner, installed before response spawning. Its read-only join observer
  shares only the original join cell and cannot retain that response/resource
  graph. Caller Scope completion does not refund the peer permit while the
  original response lease or actual response joins remain pending.
- The existing inline peer cleanup returns to that same Set's unique consumer,
  persists its opaque task-close receipt, then drives the original child's native
  cleanup. Cancellation retains the Set, actual Tokio task identities and first
  fatal source; it neither constructs component TaskIds nor acknowledges native
  I/O. A confirmed task/native close still delivers the original panic to the
  listener supervisor. Ordinary response body errors and requested cancellation
  retain their local handling. This adds no Scope, task, manager or cleanup actor
  and does not establish the rest of the transferred-user graph or enable any
  resourceful production factory.

## 0.0.1

- 经项目所有者授权清理旧 Release 和 tag，基于当前 main 源码发布统一的首个正式版。以下旧编号条目仅保留兼容性背景，不代表仍可下载的发布记录。
- 配置、控制 API 和事件信封继续使用既有 V1 契约，先前实现的能力保持不变。
- 修复 Windows TUN 路由初始化时继承系统默认 Loopback 标志的问题，以及 macOS 路由锁被继承或复制的文件描述符延长持有的问题。
- 旧版 0.0.4 至 0.0.16 的版本号高于新基线；切换至此版本需手动安装，不会通过递增版本检查自动升级。

## 0.0.16-rc.202609070904

<!-- Record implemented but unsealed compatibility changes here. -->

- 固定目标 `direct` 入站默认同时转发 TCP 和 UDP。升级前只有 TCP 的监听现在也会绑定同端口 UDP；若要保持 TCP-only，应将该入站或全局 `runtime.udp.enabled` 设为 `false`。任意一层禁用 UDP 都只绑定 TCP，热更新会重新协调监听，绑定失败通过既有事务回滚。协议配置仍为 `type`、`target` 和 `port`，不新增 `network` 字段。
- `zero build-info` 新增 `protocol_capabilities:` JSON 行，内容复用既有协议能力记录。控制器应确认当前构建中 `direct` 入站 UDP 能力为受支持后再下发 UDP 转发；旧内核接受 `udp.enabled` 并不意味着支持该转发。未编译所需 UDP 运行时的构建会在配置验证阶段拒绝启用 UDP 的 direct 入站。
- WebSocket 自定义 `Host` 现在替换拨号地址生成的默认 Host，避免发出重复 Host 头；连接地址、TLS 及其他头的配置不变。

## 0.0.16-rc.202609060636

`zero validate CONFIG` 仅校验当前构建支持的配置和资源，不再实例化 Engine / Proxy、获取 Fake-IP 状态锁或读取配额状态。安装器可在旧内核运行时执行该命令。成功不代表运行端口可用、权限满足或持久化数据兼容；后者仍由运行启动和独立状态检查负责。CLI 输出保留 `config valid` 统计，移除校验阶段误报的 `engine started` 日志。

## 0.0.16-rc.202609051609

<!-- No compatibility changes in this release. -->

## 0.0.16-rc.202609050728

<!-- Record implemented but unsealed compatibility changes here. -->

- 空入站且无 TUN 的运行配置不再以 `NoInbounds` 退出，保持管理循环供控制器通过现有 `config.apply` 事务添加监听。首次绑定失败仍保留空配置供重试，移除最后监听后返回待命。
- API 与事件信封版本不变。依赖空配置启动失败的进程内集成应显式校验自身约束；GUI 可在导入代理配置前启动管理内核。

## 0.0.16-rc.202609041712

<!-- No compatibility changes in this release. -->

## 0.0.16-rc.202609041703

<!-- No compatibility changes in this release. -->

## 0.0.16-rc.202609041004

<!-- No compatibility changes in this release. -->

## 0.0.16-rc.3

<!-- No compatibility changes in this release. -->

## 0.0.16-rc.2

<!-- No compatibility changes in this release. -->

## 0.0.16-rc.1

<!-- No compatibility changes in this release. -->

## 0.0.15

<!-- No compatibility changes in this release. -->

## 0.0.15-rc.4

<!-- No compatibility changes in this release. -->

## 0.0.15-rc.3

### Diagnostics 路由追踪使用真实会话语义

`diagnostics.trace_route` 现在构造 TCP 或 UDP 会话并复用代理运行时的路由追踪路径。域名规则没有直接命中且路由需要解析 IP 时，会通过真实 DNS 解析结果再次匹配 IP 规则。响应中的 `effective_mode`、`route_action` 和 `matched_rule` 因此反映实际运行时决策，不再使用简化推断。依赖旧诊断结果的控制端应以新结果为准。

### Connector backlog 改为有界工作集

Connector 不再让慢速或失联 Sink 导致进程内待投递队列无界增长：

- 配置 outbox 时，事实事件先写入持久化 journal，内存只保留有界工作集，其余记录按空位从磁盘分页恢复；
- 未配置 outbox 时，事实事件通过停止继续消费事件源施加背压，不会静默丢弃；
- `flow.updated` 与 `stats.sampled` 是可丢弃采样，只做 best-effort 投递、不会写入 outbox；工作集已满时优先替换同一 Sink 的旧采样，不驱逐事实事件；
- `api.dispatcher.max_in_memory_deliveries = 0` 表示 outbox-only 模式，因此必须同时配置 `api.outbox_path`；
- `max_retry_attempts` 默认值由 `3` 调整为 `10`，显式配置不受影响。

事件 Sink 不应把吞吐采样当作可靠事实流；需要恢复保证的消费者应使用事实事件并配置 outbox。

## 0.0.15-rc.2

### 撤销开发期固定中心 API

项目尚未发布 Connector 合同，因此开发期的节点注册、同步、traffic、presence、访问配置和私有命令设计直接撤销，不保留兼容层。

已移除顶层 `push`、`PushConfig`、`/api/v1/nodes/{node_id}/*`、中心 OpenAPI、conformance 和 production gate。外部控制器通过 Zero API/gRPC 管理节点，并使用 `config.apply` 注册通用 `api.event_sinks`。Connector 只向完整 Webhook URL 推送 `zero.event.v1`，并定义 HTTP 状态确认分类。

### 公开 Cargo feature 改用 kebab-case

构建入口不再暴露下划线式能力名。构建脚本、CI 和制品 feature 校验需要完成以下迁移：

| 旧名称 | 新名称 |
| --- | --- |
| `status_api` | `status-api` |
| `event_dispatcher` | `event-dispatcher` |
| `sink_jsonl` | `sink-jsonl` |
| `panel_connector` | `connector` |
| `grpc_api` | `grpc-api` |

Rust 函数、模块和变量仍按语言规范使用 `snake_case`；本次变化只影响 Cargo feature 名称和二进制对外报告的 feature 字符串。历史候选证据保留其原始名称，不得重写后冒充新候选。

### 引擎生成事件使用跨启动唯一 ID

旧事件 ID 仅由事件类型、进程内 flow ID/序号和毫秒时间戳组成。进程快速重启后这些值可能复用，使 Connector 接收端或 Sink 把新事实误判为已处理事件。

新语义：

- 每个 `EngineEventLog` 创建时生成一个 128 位随机 epoch；
- 所有引擎内部生成的事件 ID 均以前述 epoch 限定，在同一进程内重放时保持不变；
- 通过进程内 `emit()` 注入、由调用者拥有 ID 的外部事件保持原 ID；
- `event_id` 的内部拼接形式不是公共契约，消费者只能比较完整字符串并用于幂等去重。

该变化不修改 `zero.event.v1` 的 JSON 字段形状，但修正了跨进程启动的唯一性语义。任何依赖旧 `{type}:{flow_id}:{timestamp}` 格式解析的消费者必须删除该解析逻辑，改用 `event_type`、`payload.record.flow_id` 和 `occurred_at_unix_ms` 等正式字段。

### 用户速率改为 Zero 主体策略聚合

开发态预资格期间，`up_bps` / `down_bps` 曾被描述并执行为单条 TCP/UDP flow 的限制。该语义允许同一主体通过增加并发连接绕过带宽策略，不满足 Zero 主体策略的定义。

新语义：

- 同一 `principal_key`、`policy_revision` 和双向速率组成一个 Zero 主体策略身份；
- 该身份下的并发 TCP/UDP 会话共享上传、下载 GCRA 时间线；
- revision 或速率变化建立新时间线，旧会话在确认式清退前继续持有旧策略；
- 没有 `principal_key` 的入站默认限速仍按会话独立执行。

JSON 字段形状和当时的 `zero.panel.v1` schema ID 不变。该修正发生在首个清洁 release candidate 和正式生产签字之前；历史开发态 manifest 只能证明当时的每流实现，不得继续作为当前候选产物证据。接收端无需修改 wire payload，但容量规划和限速验收必须改为并发 TCP/UDP 聚合测试。

## 0.0.15-rc.1

### `EventSource` 统一为实时订阅

旧语义存在两个不同实现：

- `Engine::subscribe()` 返回一次性的 `Vec<RawApiEvent>` 历史快照；
- `EngineHandle::subscribe()` 返回实时 `EventSubscriber`。

新语义：

- 所有 `EventSource::subscribe()` 都返回实现 `EventStream` 的实时订阅；
- `latest(limit, filter)` 只用于读取近期历史；
- `since(sequence, limit, filter)` 用于按事件序号恢复，返回 `requested_after`、`actual_from` 和 `has_gap`；
- `has_gap = true` 时，消费者不得直接继续套用增量，必须先通过快照或 Query 重建状态；
- 包含 flow 生命周期的实时订阅仍可在增量前发送合成的 `flow.snapshot`。

进程内 Rust 实现者需要：

1. 将 `type Stream = Vec<RawApiEvent>` 替换为实现 `EventStream` 的实时流；
2. 实现阻塞 `recv()` 和非阻塞 `try_recv()`；
3. 实现新的 `EventSource::since()` 游标恢复方法；
4. 不再把 `subscribe()` 当作历史查询使用。

### EventDispatcher 投递时序

EventDispatcher 从周期性事件环扫描改为持有一个实时订阅：

- dispatcher 不再反复把历史快照当作新事件扫描；实时订阅仍按配置的轮询间隔排空并投递到 Sink；
- `flow.snapshot` 仍只用于实时客户端同步，不投递到 JSONL/Webhook；
- Webhook、重试、死信和 Sink 过滤语义保持不变；
- 外部 Sink 应继续使用 `event_id` 去重，并按 `source_id + sequence` 检测缺口。

### 对外 GUI 影响

IPC、HTTP SSE 和 gRPC 的 wire 格式保持 `zero.api.v1` / `zero.event.v1`，现有 GUI 不需要因本次待发布变更修改帧解析。GUI 仍需遵守 `0.0.15-rc` 建立的快照与增量合并规则。

## `0.0.15-rc`

### Flow 订阅改为“基线 + 增量”

包含任一 flow 生命周期事件的 IPC/SSE/CLI 实时订阅，在订阅确认后先收到 `flow.snapshot`：

1. 使用 `payload.records` **替换**当前活动连接集合；
2. 记录快照 `watermark`；
3. 按 `flow_id + revision` 合并后续 `flow.started`、`flow.routed`、`flow.updated`；
4. 收到 `flow.completed` 后从活动集合移除，并由 GUI 自行保存需要展示的历史；
5. 不把 `recent_flows` 当作断线重建或长期历史数据库。

`flow.snapshot` 是同步基线，不进入事件环，也不会投递到 JSONL/Webhook。`flow.completed.payload.record` 是自包含完成事实，新客户端应优先解析 `record`，同时容忍旧内核没有该字段。

### GUI 兼容分支建议

| 内核版本 | GUI 行为 |
|----------|----------|
| `< 0.0.15-rc` | 使用 `active_flows` 查询作为活动连接基线，并兼容旧 flow payload |
| `>= 0.0.15-rc` | 等待 subscribe ACK 和 `flow.snapshot`，之后按 revision 合并增量 |

## 新增条目的要求

后续每个破坏性或语义性变更必须在发布前补充：

- 首个受影响版本；
- 影响的通道和消费者；
- 旧语义与新语义；
- wire 标识是否变化；
- 兼容窗口和可检测条件；
- GUI/SDK/面板的明确迁移步骤；
- 对应回归测试位置。

开发期间只在版本矩阵和 `## Unreleased` 下登记，不预判最终发布版本，也不写入 Cargo 的 `-dev.N` 构建号。完整测试通过后，由 `Prepare Release` 工作流或 `scripts/release.sh` 将矩阵行、章节标题和 workspace 版本一起封板；禁止手工分别修改这些位置。

Startup, supervision, reload and transaction-drain futures separate their heap-owned phases to fit the native Windows main stack. A one-MiB-thread regression reaches actual Ready and confirms shutdown; no larger process stack is required by the execution path.


第二轮云端续作新增内部 Rust `ProbeCall`/`RuntimeHost::run_probe`、Direct Service 原件票据及
同 supervisor 的已取消原 carrier 清理轮询。嵌入使用者应驱动实际 host 生命周期，不能把
Service facts、body 完成或 Drop 当成原件关闭。System TUN ordinary Source、可选实际 owner
预算和不可变授予 CA 的 TLS backend 接线正在组合；省略字段导出、V1 配置/API/events、CLI、
FFI 和客户端面板工作流保持原契约，最终资格尚未取得。TEMP-WG-OUTER-UDP-01 未关闭，
没有扩大其 outer_udp_proxy/reconnect 边界。未发布或部署。

- Round2 Rust integration: Scope panic sources now retain the exact `Arc<tokio::task::JoinError>` through `TaskJoinError`; its `Error::source` exposes the original join error. Internal consumers that directly downcast the immediate source must follow this wrapper. This does not change V1 command/config/event or wire fields. Command cleanup, caller ACK and byte custody are separate; supplied control-book owners retire the shared command Scope after their actual frontends join.


### Engine event subscriber custody and limits

The existing Engine subscriber registry now owns one original filter, exact logical
registration, physical queue workspace and retained queued-event reservations.
Dropping a receiver removes that registration without requiring another published
event. Taking a retained event out of its queue does not return its pending-count
or statistics-byte allowance; `into_shared` transfers the same immutable original
after its next owner has prepaid custody. This is logical event custody, never an
I/O close or TaskScope completion receipt.

Six optional runtime fields preserve omitted export shape:

| Field | Default | Range | Unit |
| --- | ---: | ---: | --- |
| `event_subscriber_max_pending_events` | 1024 | 1–1024 | queued/dequeued retained events per original subscriber |
| `event_subscriber_total_max_pending_events` | 65536 | 1–1048576 | retained queued events across that Engine |
| `event_subscriber_max_registrations` | 4096 | 1–65536 | active/pending/retiring original subscriber books |
| `event_subscriber_total_stats_max_bytes` | 64 MiB | 1–256 MiB | existing serialized statistics payload allowance, overall |
| `event_subscriber_max_filter_bytes` | 64 KiB | 1–1 MiB | actual original filter Vec/String capacities |
| `event_subscriber_total_max_storage_bytes` | 8 MiB | 1–256 MiB | queue arrays, filter/book/registry storage and genuine owned initial envelope/workspace |

The existing per-subscriber statistics default remains 1 MiB. The std channel
retains its original 1024 physical slots, allocated only when that actual
subscriber is created; logical pending limits can grow on the same queue.
Registration/queue maxima are independent admission dimensions, not upfront
allocation counts. New overall defaults are kernel policy, not upstream defaults
or RSS limits. Fixed opaque std synchronization metadata is bounded by actual
registration count; the byte ledger measures its declared payload/storage envelope.

A genuine owned initial snapshot keeps its independent same-Engine storage
reservation through retained delivery and does not consume an old queued-event
slot. Production HTTP/IPC/gRPC and Connector continue their existing direct live
subscription/borrowed initial encoding paths. Budget refusal returns the existing
API error envelope/status, never a false subscription acknowledgement or fallback
subscription. `EngineHandle::subscribe_control_live` now returns `ApiResult`;
embedded Rust callers must handle admission failure. Existing EventSource wire
shapes remain unchanged.

Cold construction, pure candidate validation and final configuration publication
consume these same books. Shrink is Busy while actual retained originals exceed
the target; growth preserves the original channel/filter/event identities. Dead
weak registration/vector allocation remains charged until actually destroyed or
compacted. No live event, statistics history or filter is evicted to fit a limit.


### Resourceful command diagnostics execute their original asynchronous work

Acknowledged DNS lookup, route trace and fixed-target probe commands now await
their original boxed asynchronous producer directly. The already asynchronous
outbound-probe command uses that same path. They no longer occupy a blocking
parent thread while waiting for a child lookup/material operation in the same
blocking pool. Existing synchronous CommandService entry points still use the
caller's existing Tokio runtime; no second runtime, pool or resolver is created.
Fixed-target probing remains TCP connect-only with its original two-second limit,
endpoint selection and egress. Command and response wire shapes are unchanged.

CURRENT frontend work is strongly installed in its existing Host command row
before the first await. The original caller and existing receipt monitor retain
that exact work and cleanup continuation; no frontend execution task is added.
NoCURRENT uses the existing finite command Scope's actual Auxiliary work and
Critical cleanup registrations, retaining its one PendingCommand permission
through actual joins and registration ACK. It does not create a blocking Tokio
outcome for an asynchronous task. Original query/native/User receipts remain
separate from command/task completion.

A frontend's precise observing producer is handed off only after its actual
registration, command custody and work continuation are installed. A separately
captured producer remains a wait gate; merely holding a public observation or
counter cannot issue that handoff. This removes complete->wait_joined waiting on
its own outer reply observer. An async continuation panic retains its real opaque
payload in AsyncCommandPanic and the existing finite row's typed fault receiver;
it is not a fabricated blocking JoinError or TaskFailure. Unknown cleanup remains
owned and never authorizes refund/reopen. Known physical retirement permits
recovery while the returned original fault is still strongly retained.


Endpoint list/get/detail 生产查询改用同原配置、Source 写观测及实际 WG/流量/会话
原件的同步借阅，原响应账本先计行工作区再物化；HTTP/IPC/gRPC 既有 wire、
分页、权限、错误及详情 schema 不变。Rust 新增具体 Engine/Proxy endpoint
借阅视图与固定公共 peer-id 编码助手；不改既有结构字面量或配置省略导出形状。
原 QueryService 的 genuine owned 调用仍有库职责，生产路径不回退深复制。
借阅不授 I/O/任务/关闭权，所有 guard 在 await/退款前销毁；具体说明见
原件借阅续作。
本片仍需实际统一编测，不据接口或历史局部通过宣告完整 DNS/控制域关闭。


### Shared QUIC buffer accounting continuation

Two optional runtime fields retain the omitted export shape:
`quic_max_queue_packets` defaults to256 (range1..256) per actual existing
FIFO; `quic_total_max_buffered_bytes` defaults to64MiB (range1..1GiB) across
the same Host carrier root. These are on-demand admission ceilings, not
upfront allocations, FD totals, per-identity limits or RSS guarantees.

The root issues one pure buffer book through actual ResourceAccess. A retained
backing/codec/copy/receive workspace keeps its original credit through pending,
failed and retiring custody. Transfer splits the existing credit; it does not
create a second book. Refund and policy-growth wakeups run outside both the
byte-book and original-root locks. Each actual writer retains its own inline
waiter and waits for a complete requested amount. Oversized requests fail
without waiting; a cancelled waiter has no byte credit to refund.

The pure handle remains usable for original cleanup after business cancellation,
without granting IO, task, native-close, logical-user or Scope authority. Limit
facts participate in cold recipe identity/reuse and the existing StopOld
transaction; a live original cannot silently change its queue policy. Held pure
output stays charged across an otherwise confirmed policy installation.

This common producer/configuration precondition is not completion of QUIC,
transport or budget migration: actual native/borrowed/Mask FIFO consumers and
codec peak projections still require B's complete paired implementation and
original wire/Scope regressions before domain qualification.


GET /api/v1/events now encodes the same original Engine history under its
existing short synchronous guard. It measures the legacy envelope and prepays
the actual response Vec in the same Host control book before allocation, then
releases history before native output can await. No event String/payload or
selection Vec is cloned first. Existing history/event identity, order and wire
shape remain unchanged; the genuine owned Engine.events_snapshot API retains
its library role. The superseded private HTTP DTO branch and body variant are
removed. New same-root refusal/recovery/Pending-output regression still needs
the exact frozen-input run before qualification.


The same carrier book now also issues a concrete three-size working reservation
for an existing QUIC Entry: actual receive scratch, one transmit peak and one
receive peak. Bounds come from the owning native/borrowed/Mask producer; the
helper neither parses private configuration nor truncates native GSO to a
single borrowed datagram. It stores only prepaid credits, not another frame
pool or IO resource. Actual backing must disappear before a working credit
returns to its same lane. Return wakes that lane even when the root has no
unreserved bytes; additional queued frames still acquire the same root credit.
Its fixed bookkeeping count belongs to the actual Entry admission, not a claim
that payload bytes measure opaque synchronization metadata or total RSS. This
common precondition and its new regressions still await paired production
consumer activation and qualification; no gate is enabled by the helper.


The optional runtime `component_total_max_tasks` (default 4096, range 1–65536)
limits the same Host's actual component and inbound Scope registrations across
instances. Pending concrete launches, running tasks and native-joined exits
awaiting the original supervisor acknowledgement all remain charged. Existing
per-Scope limits still apply. A cold inbound prepays its actual Main launch
before native bind; its original Scope Start fence still controls execution.
Only a positively never-spawned launch can roll back without a task receipt.
Dropping a Scope, aborting a body or observing a join does not refund a hosted
registration. This counts registrations, not OS threads, opaque metadata or RSS;
control worker and process-job books retain their separate units. Omission keeps
the existing serialized configuration shape. Policy changes enter the existing
source/component stop-before-start barrier; source-specific worker projections
and the paired Packet implementation still require activation and qualification.


Optional `packet_windows_ring_capacity` retains the original 64MiB Wintun
StartSession request. The existing SDK requires a power of two from 128KiB
through 64MiB. `packet_windows_ring_total_max_bytes` defaults to 128MiB for the
same Host and accepts 128KiB through 1GiB independently of one request. A total
smaller than one request is a valid policy: the actual provider must refuse
admission before StartSession. These units describe requested capacity, not SDK
mapping bytes, opaque allocations or RSS. Omission preserves the old export
shape. Windows device recipes include both cold facts; request changes must
retire the original session, real reader and original registration before a new
session starts. Shared credits include pending/failed/retiring sessions until
matching EndSession and actual reader join/ACK. Borrowed views reuse their
session's existing request. The actual SDK consumer now prepays from that same
Root before CreateEvent/StartSession, retains unconfirmed requests, and refunds
only after its own session settlement and reader registration ACK. Ring-only
changes affect actual Windows SDK device dependencies; plain WG UDP and other
platforms do not inherit an SDK resource identity. Windows GNU typechecking is
not actual privileged SDK operation qualification.

Optional `packet_driver_metadata_total_max_allocations` (default 16384, range
1–1048576) and `packet_driver_metadata_total_max_bytes` (default 16MiB, range
1–256MiB) describe the same Host's actual prepaid Packet-driver metadata. They
are distinct from frame, native-read, transmit and requested-ring units. Vector
growth pays old and new real capacity; surviving weak headers remain charged
until deallocation. All five lanes validate/install atomically, so a failed
shrink changes none. Omitted fields remain omitted on export. The SDK/root
consumers are installed; remaining Source/actor/helper consumers still require
complete implementation and qualification, not merely these configuration keys.


The existing application control/tun/live-status CLI now owns its actual IPC
client attempt and a local ControlBudget; it never borrows the daemon's book or
creates a second RuntimeHost. Optional global
`--control-client-max-frame-bytes` / `--control-client-total-max-bytes` use the
existing IPC-frame/response-total defaults (64MiB each) when omitted and require
`1 <= frame <= total <= 256MiB`. They bound complete frames and retained payload
capacity/workspace, allocated on demand, rather than OS buffers or RSS. A later
operation reuses that same application's book; held replies/errors remain
charged, and a held shrink rejects without evicting data. Old command variants
are preserved when flags are absent. V1 JSON values, CLI output and the daemon's
15-second accepted-Apply reply remain unchanged. Client connect/read keeps its
previous unbounded observation; only original cleanup uses the existing 5-second
observer deadline. Timeout/Drop never confirms original closure.

The Unix client uses the same retained `PendingUnixConnect` original through the
additive `connect_original()` method. Windows uses the additive explicit
`ControlledPipeOwner::new_client` provider and its original CreateFileW handle,
worker and Scope; no regular-file client remains. The native provider still
separates unique-view return, matching CloseHandle/close disposition, actual
std/IO task joins and real Hosted ACK. Its partial-acquisition fact now includes
each successfully created event handle. These are additive public Rust methods;
the new server/client discriminator is private. The `serde_json` workspace
version is unchanged; only its `raw_value` feature is enabled. Client replies
borrow their prepaid wire bytes; arrays stream, object formatting uses a paid
index, and concrete TUN DTO Vec/String capacities are prepaid before decoding.
This does not close the separate server-side dynamic decoded-request DTO audit.


The process logger now uses its existing Tokio runtime and one actual HostedScope
with one concurrent registered blocking drain per configured output. Each file
still has an independent queue/controller; one blocked output does not serialize
other outputs. A finite idle job returns its real join and registration ACK
before the next job starts. File open/write/rotation/close all run on that
output's actual worker after its controller and witness are strongly installed.
The same OriginalFile must close positively before rotation/recovery opens a
successor. A failed write is retained as failed data and is never replayed.
Unknown native disposition keeps that output sealed. Physical close and error
receipt are separate; real task panic IDs/classes/sources remain original.

Optional `runtime.log.max_pending_chunks` keeps the former per-output default
128000 Write chunks (not log records). `max_pending_bytes` defaults to 16MiB
across all preparing/queued/working/failed retained chunks. `max_storage_bytes`
defaults to 16MiB for requested queue capacity, output/path/receiver storage and
concrete prepaid provider/task headers. `max_outputs` defaults to 128 original
output graphs. All four omitted fields stay omitted on export. Positive values
are checked against their actual representable layouts; no arbitrary upper
policy ceiling is added. These are independent resource envelopes, not RSS, OS
buffers, opaque formatter/error allocations or a guarantee that every dimension
can simultaneously reach its ceiling. Queues allocate on demand and pay both
old and new capacity during growth. The local minimum four physical slots is
fully charged even under a logical one-chunk policy.

Main supplies the SAME logger handle to ApplicationServices. Accepted config
Apply holds a pending intersection and commits its budget metadata before
notifying the real main driver outside publication/application locks. A held
shrink is Busy; admitted data and valid fault history are not evicted. Budget
growth can resume a full receiver without a new file/dial. Output paths, filters
and formatting remain startup-selected as before; budgets are truly live.
The existing genuine library `init_tracing` API remains, with no Kernel fallback
to it. New LogConfig fields are wire-optional, but external Rust struct literals
must add them or use `..Default::default()`.

Main explicitly drains, joins, acknowledges and observes matching file close.
It retains application panic/work failure independently of logger cleanup. The
old nonblocking backend's 100ms shutdown-send plus 1000ms acknowledgement grace
is preserved as a 1100ms best-effort observation of independently driven outputs.
An unresolved blocking call stays strongly owned until process exit; it is not
converted to successful close or detached to another cleanup task. Original
application exit codes and best-effort logging behavior are preserved. No new
Host, runtime, worker pool, watcher or task scheduler is introduced.

Additive `OriginalFile::retained_header_layout` and the existing Scope
`TaskJoinWitness::task_failure_header_layout` (now public) expose concrete layout
metadata only. They grant no IO, task, receipt or ACK authority. New logger
fault views borrow/retain their paid source; they do not export a bare new
TaskJoined/Arc observer. Standard-library opaque allocations and arbitrary
original panic payloads are not redefined as fully measured process memory.


### DNS wire backing 原件与同 Root 额度续作（开发中）

`runtime.dns_wire_total_max_buffered_bytes` 保留可选字段/省略不导出与默认 16 MiB。
本片把该同 Host 计额接到实际 DNS 自有 query/reply Vec backing：UDP 接收工作区、
TCP/DoT/DoQ 帧、DoH 自有请求/聚合应答、事务 ID/TTL/地址策略副本和持久 wire cache。
实际分配容量持续计额；Query 的 native/join/Host ACK 不归还仍被输出/缓存持有的 backing。
该单位不是总 RSS、OS socket buffer、第三方库内部分配或解析后的任意 DTO 总量。

配置仍由唯一 Proxy Apply 使用同 counter 的候选：旧 caller 不提前使用增长，新目标实际
Source 可在同次 warm 中取得预付的候选内存；失败恢复原准入而不退款实际 held backing。
缩额不足拒绝新配置，不驱逐有效缓存/应答或替换该账本。内存许可不是 IO、任务或关闭权限。

进程内 Rust 调用者需要适配：`answer_udp_query`/`answer_tcp_query` 及 prepared wire future
返回不可变的 `DnsWireResponse`；其 `AsRef<[u8]>`/Deref/as_slice 提供同原 wire 内容，Clone
共享同一实际 backing/额度。`busy_response` 现在也返回 io::Result；未获额度不能另分配无账
错误帧。真正的 standalone provider 保留显式原 owner 与库责任，Kernel 缺 book 不回退。
V1 控制 JSON、DNS wire、默认 UDP/DoH 能力、Query 原 deadline/Scope/原 pool 与 ACK 不变。
新源码及新增回归尚需实际同输入编测；不代表完整 DNS/控制域或全部高级 donor 已完成。

DNS wire配套收窄：`ResourceAccess::dns_wire_buffer_budget` 返回同原Counter的 `PacketMetadataBudget` 分配视图，只有reserve/snapshot/identity，不再把原Arc/limit setter/候选发行权交给协议consumer。`DnsWireMemory::from_host`、实际Node source内存装配同步消费该视图；配置候选仍仅真实Host/原Proxy Apply持有。此为Rust签名变化，未改配置/wire shape，不新增账本或分配。

Direct DNS UDP消费补齐：普通Direct使用同一实际CarrierOwner/Scope共享Stream与标准Datagram的原max_originals额度，新增中立`ControlledDirectCarrier`声明和具体受控Datagram request/ticket；旧`ControlledDirectStream`独立库职责保留。裸native opener/Stream票不能借此开UDP。DNS `type: udp` 选中该实际Direct角色后走UDP；同配置原件/端口不变，历史测试中UDP配置却只建TCP peer的夹具改成保留原TCP并在同端口绑定UDP、断TCP不可执行，另保现真实Stream职责/截断后TCP声明。Rust资源枚举新增variant及具体opener方法属于源码API增加，穷尽匹配需跟进；无新Host/池/解析器或Session占位。CarrierNativeKind仅诊断实际原控制种类，不是close/TaskJoined/ScopeACK凭据；关闭仍须同原件正面receipt和真实Scope门。此片尚无编译/运行资格，不代表DNS其余advanced/设备调用者或旧链删除已完成。

The runtime SDK adds `ResourceDeclaration::LogicalPacketWorkspaces`, `GrantedLogicalPacketWorkspaces`, and the `ResourceAccess` memory-only take/plural software-driver registration methods. This is a Rust enum/trait surface addition; JSON configuration and exports are unchanged. The Host prepays the exact declared workspaces on its existing Packet Root before a software Source can acquire its physical ancestor, and validates each actual registered driver plus the complete peer set. Memory admission/return is separate from native closure, driver join and Host ACK; opaque TEMP physical ancestry remains Unknown. Existing native Source singular registration and bound UDP providers retain their original responsibilities.

Kernel mask construction now consumes the same Host byte/metadata accounts through `Profile::new_owned_from_ref` and `PreparedMasks::prepare_owned`; `TcpRelayStream::from_client_prepaid` retains the actual erased IO allocation's credit. Immutable material remains with the actual Generation, while mutable framing, queued payload, driver/future and last native waker allocations keep their own custody. The existing Custom/Fragment/Sudoku algorithms, original identity bytes, half-close behavior and explicit standalone library constructors remain. Ordinary mixed XHTTP uses the accepted upload/download endpoint recipes and the same actual shared pool, original providers, Scope and generation; the download direction retains its original unmasked behavior. These Rust API additions change no V1 configuration/export shape or upstream protocol version. New mixed production and wire sources still require their exact-input regressions; neither these additions nor a type check close the remaining outbound/DNS/device caller set.

Kernel SOCKS UDP loans now preserve the actual Multiple-target session and both original TCP/UDP controllers; the BND wire relay remains metadata and never authorizes Fixed payload borrowing. The ordinary Host configuration owner now retains fully confirmed component retirement faults before publication, allowing a subsequent explicit retry while the failed attempt still returns the original typed source. Missing native/Scope/user evidence and a missing real owner remain blocking. Previous diagnostic sources survive until serial coordination unlocks. These changes add no V1 JSON, CLI, FFI, event, revision or billing fields and create no second task owner or pool. Remaining production callers and final candidate qualification are still open.


### WireGuard outer carrier retirement: development migration, qualification pending

The linked and standalone WireGuard publication paths now require their actual
same-candidate standard Host graph. The private peer constructors, independently
spawned compatibility reconnect worker, weak retiring-history queue and 30-second
replacement overlap have been removed. There is one strong retiring-original
queue; replacement and discarded candidates consume actual worker, logical-user
and native-provider cleanup before another generation can start. A warm link
without its real retained resource owner cannot be adopted as a qualified graph.
The retired device context no longer carries an Engine, generic packet-path
execution services or a partial-native-selection switch into those constructors.

Existing reconnect and endpoint-roaming behavior uses the real Source's bounded
registered actor and complete per-attempt book. Its cleanup timeout is an
observer deadline, not permission to overlap or infer close. Shared donors keep
their own native/provider receipts; software Source joins cannot mint a physical
ancestor receipt. V1 configuration, CLI, FFI, events, protocol framing and
client/panel interfaces have no shape changes in this batch.

TEMP-WG-OUTER-UDP-01's implementation exemption is removed. Production regression
sources cover unchanged reuse, native original replacement/restoration and both
linked/standalone outer paths. Per user instruction this batch has NOT been
compiled or tested; the debt is not accepted as verified closed until the exact
candidate passes original-close, pending-cancellation, failed-cleanup, rollback
and no-overlap qualification. Historical entries above describe their original
snapshots and do not re-enable the removed compatibility path.

### WireGuard outer production coverage: Stream donors and packet-only tails

The existing canonical outer Source now prepares the actual last Associated
Packet root and only its Stream donors. VMess and other Stream-only donors no
longer need a fabricated Packet capability. Trailing SS framing reuses the
same cold formatter family and physical root without constructing unused TCP
prefixes. A single-member Relay uses that same root directly. Selected Source
preparation failures propagate instead of silently omitting the device path;
linked Source dependencies require the actual canonical graph and each real
callee identity.

TCP-only Shadowsocks plugins do not participate in plain UDP framing. On
platforms without a native Process provider that existing wire uses the owning
adapter's actual UDP cache through its protocol-owned Datagram-only factory,
with the same native grants, task owner and original-close conditions. No
plugin process is spawned or represented as qualified, and the existing TCP
compatibility executor remains explicit. UDP-capable plugins do not gain an
outer Packet capability.

Production regression sources cover real VMess Stream -> VLESS Datagram -> SS
codec wire delivery and replacement for both linked and standalone WireGuard,
plus the Datagram-only TCP-plugin case on the applicable platforms. These
sources have NOT been compiled or run. This batch changes no V1 config/API,
events, CLI, FFI, protocol baseline or client/panel integration. The removed
30-second overlap remains removed. TEMP-WG-OUTER-UDP-01 is not accepted closed:
remaining private/whole-pool exclusions and plugin-backed Stream prefixes
still require their actual producer migration, followed by exact-candidate
original-close and no-overlap qualification. Rejection is not migration proof.

### Cross-platform process ownership: retain faults after actual close

Linux and Windows outbound SIP003/SIP003U assembly uses the existing native
Process/ProcessEndpoint provider, original process actor, derived endpoint and
matching native-close receipts. The shared RuntimeHost process declaration now
retains the same first original failure even if cleanup completes before the
first evidence observation. Physical completion never erases that failure or
turns a failed launch into a successful apply; repeated observations keep the
same failure identity. Regression source exercises an actual failed native
launch and consumes the original provider and Scope joins before its first
Host evidence observation. It has not been compiled or run in this batch.

macOS currently provides the concrete fixed TUN helper owner, not a general
plugin process-tree/derived-endpoint provider. Other targets without that
provider do not acquire it through a platform-name alias or a protocol
declaration. Existing plugin-independent SS UDP retains the same Datagram
owner; an actual plugin-backed Stream prefix still requires a real provider.
The macOS kqueue process filter cannot be used to manufacture recursive tree
proof: Apple's XNU explicitly rejects NOTE_TRACK/NOTE_TRACKERR/NOTE_CHILD with
ENOTSUP. See the [upstream implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_event.c).
No PID scan, process-group kill, child wait, fixed delay or TUN-helper receipt
is substituted for a plugin's full original tree and IO closure. That platform
implementation remains open; TEMP-WG-OUTER-UDP-01 is not qualified closed.
No client/panel project, V1 configuration/API, FFI ABI or protocol baseline is
changed by this fault-retention fix.

### Device persistent prefixes: standard production execution without claims

Device preparation now consumes only outer paths referenced by admitted actual
devices and the immutable material from their same canonical cold pass. It no
longer scans every outbound/relay, reconstructs claimed leaves or silently
builds a compatibility device path. SOCKS/SS cold metadata uses the existing
registry's direct data projection instead of creating executable operations;
qualified VLESS/SS no longer preserve a packet-only claim for Source consumers.

Linked WireGuard, standalone WireGuard and their actual retained reconnect
actors now store a concrete RolePacketPath. Its root opens the standard
Datagram role, its prefix uses the existing weak-generation native Stream
chain, and SS tails consume the exact retained cold codec family and prepaid
receive workspaces. PreparedUdpPacketPathOperation and PreparedTcpRelayPrefix
are removed from this complete device path, together with their old Source
binding helpers, duplicate root-binding field and discarded preparation
branches. Acquisition still uses the same real driver caller, per-attempt
loan/controller book, original providers and TaskScope; dependency/network
changes fail before a new open, and actual retirement remains mandatory before
reconnect or replacement.

The previous description of a trailing SOCKS formatter was incorrect. The
implemented SOCKS protocol has only a root association, so its original
non-root Packet restriction is restored; it does not gain an invented codec
or Associated executor. This introduces no protocol combination or V1
configuration/API/FFI change. Regression source now disables the executable
SOCKS/SS claim projections while preparing and refreshing real cold Source
graphs, retains path-order/dial facts, and checks missing-plan rejection.
No compilation or tests have run in this batch. Ordinary business TCP/UDP,
remaining private/whole-pool producers and RetainedSource::Legacy callers are
still migration work; the macOS plugin provider and exact-candidate native
close/no-overlap qualification remain open. TEMP-WG-OUTER-UDP-01 is not declared
closed by this change.


### Business UDP packet-codec relays: concrete standard-role execution

Existing packet-codec relay callers now select their complete actual Datagram
root and native Stream donor graph before creating claims. The same concrete
RolePacketPath used by device Sources also executes these Business callers,
without PreparedTcpRelayPrefix, claimed packet operations or a private pool.
Its weak actual role identities, dial facts and network epoch are checked
before opening; the cache key also includes intermediate codec identities.
Business openings retain their actual accepted/raw caller, logical Datagram
registration, original protocol controller and Host byte/metadata budgets.
They never borrow a Source grant. Encoded-hop and final-hop accounting and the
existing response worker/cache retirement path are retained.

The pure final codec is prepared once by the owning adapter cold projection,
including callers whose prefix remains compatibility-owned. That receiver no
longer creates a discarded TCP/UDP claim. Intermediate compatibility framing
uses the same cold projection; PreparedUdpPacketPathOperation::datagram_source
and the duplicate extend_with_source conversion are deleted. The former
Source execution through an Associated PreparedTcpRelayPrefix is also removed.
Existing unqualified prefixes retain their actual compatibility owner; this
change does not qualify them by weakening admission or add protocol grammar.

Compatibility codec relays now select their actual build root before any TCP
preparation. Only an Associated root prepares its real shorter Stream donors;
intermediate and final pure codecs keep one cold adapter family and never
create TCP candidates or packet operations. The attached Datagram preparation
of persistent TCP prefixes also skips unused codec operations and duplicate
TCP-prefix copies. Compatibility recipes retain one executed root and its
codec suffix instead of a history of shadowed Datagram layers; the actual
shorter TCP path still retains every required underlay. The old generic extend
entrypoint and reverse search through executable layers are removed. This does
not turn codec retention, cache eviction or metadata disposal into original
close evidence, and existing private/pool admission remains unchanged.

Cold regression source disables the executable SS/SOCKS/VLESS claims, covers
multi-codec and Associated-prefix selection, distinguishes the network epoch,
rejects absent original callers and preserves library-prefix selection with
all intermediate/final SS claims disabled. Additional source checks each
codec's UDP policy and rejects non-root SOCKS association grammar before any
donor preparation. These regressions have not been run. No builds,
compilation, tests, commits or pushes were performed for this batch. Other
business TCP/UDP compatibility producers, private/whole-pool paths, the macOS
plugin Process provider and final original-close/no-overlap qualification
remain open. TEMP-WG-OUTER-UDP-01 is not declared closed.

### HY2 outer Source: actual authenticated-pool original handoff

Non-hopping HY2 WireGuard outer paths now consume cold Packet facts from the
same named standard Datagram recipe and existing authenticated pool. The pool
installs its exact Metadata original's protocol cleanup control before its real
setup task or native IO, and transfers the actual waiting caller's observer.
Its Packet and Quinn endpoint use the same original paired view/driver graph;
physical receiver confirmation is distinct from authentication and loan delivery.
Cached borrowers validate the live original, full endpoint/binding/DNS epoch
and observer, and cannot revive a retiring original through a historical proof.
Initializer cancellation stops that original setup; reopening still consumes
the old protocol/native/user/task receipts. Root-held protocol cleanup waits
the original operation across observer deadlines and publishes its actual
user/driver receipt before the native provider closes. No new pool, HY2 claim,
protocol SPI, task owner or V1 config/API/FFI shape is introduced.

Neutral Rust collaboration surfaces add observation of an already retained
Metadata original, same-original protocol retirement, and sealed native Quinn
endpoint receiver preparation. Paired Packet/endpoint ownership is available
with quic_h3 alone, without relying on unrelated transport feature unions.
Regression source covers real linked/standalone WG wire delivery, unchanged
pool reuse, actual original replacement, and cancellation while a genuine
QUIC handshake is pending. These sources have NOT been compiled or run.
Hopping HY2 outer custody, other unqualified upstreams and final same-candidate
close/no-overlap qualification remain open. TEMP-WG-OUTER-UDP-01 is not closed.


### Outer upstream follow-up: four implementation changes, two open items

HY2 hopping outer Sources retain the same authenticated protocol original and
live Quinn endpoint while replaced UDP wires supply their actual native close
reports and packet registration ACKs. A sealed continuation validates both
original claims, the exact old receiver and its native closure, the new wire
in the same pool, the same Packet queues and unchanged actual endpoint driver.
Receiver publication is atomic against that exact previous handoff. The first
protocol Root stays charged across hops; final cleanup preserves its original
packet registration map and adds the actual endpoint driver receipt. Cancelled
or incomplete cleanup retains the original owner. Rotation creates no second
pool, reauthentication, timed overlap or inferred native-close evidence.

Encryption-backed VLESS Vision now executes existing WS/H2/HTTP-Upgrade and
gRPC carriers through standard roles. Encryption bypass retains the underlying
carrier; framed TLS alone cannot authorize it. The existing implicit Vision
XUDP role remains distinct from ordinary TCP. Nested gRPC stream carriers run
inside their existing original initializer/H2 driver, with the same TLS/File/
ECH owners and complete hashed carrier identity, without another driver owner.

Standalone and outer-backed WireGuard Stream donors use the same canonical
cold graphs. Preparation follows actual WG dependency order and exposes only
already-prepared donor owners for same-pass decoding. Its scoped lookup holds
a weak candidate identity and clears on every exit. Actual named/generation
bindings, transitive replacement, root-only grammar and cycle rejection remain
authoritative. The duplicate linked cold conversion is removed; device Source
execution still uses the concrete standard role path.

Regression source covers real encrypted Vision TCP/XUDP framing, actual gRPC
lower recipes without compatibility claims, WG donor cold ordering, linked/
standalone hopping outer delivery, original wire closure while its endpoint
persists, and receipt enrichment while actual protocol Host ACK is pending.
These sources have NOT been compiled or run. Only individual Rust files were
formatted and diff whitespace checked. No V1 configuration/API/events, CLI,
FFI, protocol baseline, commit, push or client/panel changes are included.

The six-item follow-up is NOT complete. Reverse-enabled VLESS still retains
its explicit active-Service compatibility owner and private runtime; migrating
its standard Service/source/tasks/providers remains implementation work. The
macOS general plugin process-tree/derived-endpoint provider is also absent;
the fixed TUN helper is not a substitute. Both admission restrictions remain.
Exact-candidate compilation and actual native/Scope/no-overlap qualification
remain outstanding. TEMP-WG-OUTER-UDP-01 is not declared closed.


### Active reverse ingress: protocol execution before host migration

Rvs worker demand is now separate from the independent-library carrier opener.
The existing compatibility bridge uses that same protocol demand, serialization,
retry pacing and status state. It does not create a second demand registry.
Standard VLESS Stream roles can frame an explicit internal DialedIngress Service
at the actual configured endpoint, without a synthetic business identity or
routing domain. They transfer the real control IO before its retained protocol
preparation awaits the response; ordinary TCP retains its existing behavior. MUX roles borrow
their same-owner ordinary control role through a weak reference, where that
actual role exists, instead of sending Rvs through a business MUX substream.
In a Service relay only the terminal role receives DialedIngress; prefixes
remain ordinary control tunnels. No reverse-enabled production gate is widened.

The standard request driver now consumes reverse control frames, status and
reverse source/local metadata in the existing accepted Scope. Control does not
mint a business identity or enter the route queue. The protocol source does not
write a second response or wrap Vision a second time. Source construction
requires the actual accepted caller; the caller still owns its actual loan,
original provider, scope and retirement. Regression source covers pending real
authentication on one shared gRPC original, forward/reverse logical loans,
control-only frames, metadata and actual driver joins, plus pure demand pacing.
These sources have NOT been compiled or run.

This is not completion of active-Service migration: the production service
preparer still constructs its private transport runtime and compatibility
carrier/source. Canonical cold ownership, source ingress identity, carrier
private tasks, provider receipts and transactional retirement still must be
completed before its ordinary production gate opens.
TEMP-WG-OUTER-UDP-01 remains open.

For macOS, Apple's documented es_new_descendants_client is available from
macOS 27 and requires the Endpoint Security client entitlement. It is not a
provider for the existing supported generic plugin path or a complete native
close proof. No Endpoint Security helper, entitlements, minimum OS requirement,
process-tree/derived-endpoint receipts or plugin admission are introduced here.
Reference: https://developer.apple.com/documentation/endpointsecurity/es_new_descendants_client(_:_:).md


### Active Service task custody and deferred control preparation

Active ingress Main, connection workers and compatibility MUX route tasks now
register in one bounded HostedScope using the existing RuntimeHost component
task book. Proxy clones retain that same actual owner independently of an
interrupted orchestration future. The three private JoinSet owners and their
abort-based replacement/substream shutdown chain are removed. The original
MUX EOF grace remains, followed by cooperative cancellation; the external
host still consumes every actual task join and registration acknowledgement.
This brings these Service tasks under component_total_max_tasks; it does not
put carrier-private library workers into that Scope.

Candidate Main grants are reserved cold before stopping current Services.
Each connection worker also reserves its actual launch before carrier preparation;
capacity backpressure opens no new carrier and is not a readiness/close proof. A
quota refusal leaves current work running. Once retirement begins, a timeout
or interrupted waiter retains the exact original Scope, pending tasks and
collected TaskJoined/error Arcs. Original failures are retained before Host
ACK. A separate inline driver consumes those same exits while startup/reload
is suspended; it starts no observer task and retains no success-history table.
Requested watch-stop exits are distinguished from unexpected Main exits.
Failed/unconfirmed Service task retirement blocks resource recovery rather
than presenting it as a completed cleanup.

Standard VLESS DialedIngress now transfers its actual control IO/controller
before Rvs protocol preparation can suspend. That same IO retains the real
preparation future across an interrupted read waiter, sends the target-free
header, validates the response and applies Vision once. Ordinary TCP retains
its existing response behavior. The original serialized protocol demand stays
with the actual accepted driver until the first complete authenticated MUX
frame. No new pool, native origin, business identity or protocol combination
is introduced. Regression source covers original pending TCP reads, interrupted
and expired Scope cleanup, retained failure identity, actual Host ACK/task
credit, quota refusal before StopOld, inline observation, and a retained gRPC
loan while the real Rvs response remains pending. None has been compiled/run.

Active-Service migration is still incomplete: its production preparation still
uses a private VlessTransportRuntime and compatibility carrier/source adapter.
Canonical factory/dependency assembly, carrier-private task ownership and
original provider retirement remain required before ordinary admission widens.
Scope joins do not prove those native resources closed. TEMP-WG-OUTER-UDP-01
remains open. No commit, push, V1 config/API/FFI or client/panel change is made.

The owner confirmed that no Apple Developer Program team or Endpoint Security
entitlement is currently available. Optional scripts/macos-es prepares an ES
client capability probe, explicit-team/profile signing inputs and an enrollment/
request worksheet. It subscribes to no events, starts no processes or daemon,
changes no normal runtime admission and always reports the process-tree
provider as unqualified. No account enrollment, payment, entitlement submission,
certificate issuance, compilation, signing or installation has occurred. Apple
approval and signing credentials remain external requirements; a successful ES
client creation/disposal is not a plugin process-tree or endpoint close receipt.


### Active ingress compatibility branches and retired Rust entrypoints

This continuation removes the private active-Service VLESS runtime and its
old MUX TCP/UDP dispatcher, relay/task chain and MUX-only sniff entrypoint.
The unused Rust `VlessReverseBridge` / `into_reverse_bridge` API is removed;
in-process callers must assemble the protocol-owned standard reverse Source
with the actual canonical Stream dependency. The internal prepared-operation
trait and source-relative material callback are removed too. Recovery retains
concrete cold factory recipes in the same persistent Service owner.

Existing `zero-aead-v1` TCP framing and ordinary UDP framing now use actual
Stream/Datagram factories, including gRPC and framed carriers. This does not
change Zero AEAD UDP into XUDP. Encrypted Vision Browser/XHTTP configurations
use their existing actual lower carrier and the standard upper MUX owner;
preconnect Vision continues through its actual lower preconnect provider.
The Source hands off the sealed original loan identity. Packet/metadata roots
without socket addresses retain unknown endpoint facts rather than inventing
listener endpoints or TCP/UDP admission.

Regression source covers real framed Zero AEAD TCP, encrypted Vision XHTTP,
Zero AEAD gRPC Datagram loans and interrupted reverse Source cleanup, original
native/driver receipts, and a native Metadata original without socket endpoint
facts. Architecture regressions now require absence of the retired executors.
These sources have NOT been compiled or run. Formatting and whitespace checks
are source checks only. Unsupported provider graphs fail cold; that rejection
is not completion of their remaining migration. General macOS plugin process
tree ownership remains postponed pending Apple authorization. No V1 config,
API/events, CLI/FFI, protocol baseline, GUI/panel, commit or push changes are
included. TEMP-WG-OUTER-UDP-01 remains open.

### Virtual reverse providers and their actual cross-protocol borrowers

The endpoint-free `VlessReverse` outbound now selects protocol-owned standard
Stream/Datagram roles over the same adapter PortalRegistry and original accepted
MUX workers. Its virtual-only logical TCP/UDP runtime executors are removed.
TCP and UDP use the existing bounded physical FIFO without per-flow pumps;
empty datagrams, target changes, source/local metadata and wire framing remain
in the owning protocol. Ordinary selection and prefix borrowing consume the
same real installed role generation. This admits virtual reverse roots to the
existing qualified cross-protocol Stream/Datagram grammar, including cached
VMess gRPC consumers; it does not create a Packet role or a new relay grammar.

The neutral Rust component contract adds `AcceptedCarrierSources` and the
concrete `ComponentRoles.accepted_carriers` publication. Custom Rust component
builders must publish the actual same-Host provider when declaring this resource;
this is not a public protocol SPI, config option, or fabricated native grant.
Each provider record retains the original caller, bound accepted resource,
physical driver witness and issued logical-use counter. Ordinary replacement
accounts for this resourceful owner. Workers become selectable only after real
resource/driver/provider publication. Unpublished/failed drivers remain in their
original Source graph, and cancelled FIFO preparation returns the actual SID.

Source stopping now fences new borrowing before native cancellation, retires
actual transitive consumers and waits for their transferred views. The existing
replacement transaction is retained before stopping reverse Control originals;
ordinary Source acquisition pause still requires its true idle/close state.
Full Source digests and actual host dependency identities participate in cold
replacement. Logical resource return, caller/driver registration ACKs and the
Source's original listener/Metadata native receipts remain separate. Retired
managed portals are reclaimed only after their actual worker/provider return.

Regression source covers real raw/WS/H2/gRPC reverse traffic, empty and
multi-target datagrams, pending-IO unique loan return, VMess gRPC borrowing,
actual mKCP/QUIC originals and Source-budget replacement. These sources have
NOT been compiled or run; formatting and static checks are not runtime proof.
Other graphs still excluded by their owning native-provider qualifications,
including active ingress without a canonical Stream provider, remain unfinished
migration work. Cold rejection is not completion or feature-preservation proof.
Apple process-tree authorization and TEMP-WG-OUTER-UDP-01 remain open. No V1
configuration/API/event, CLI/FFI, protocol baseline, GUI/panel, commit or push
changes are included.


### Native Node DNS detour provider migration

Node DNS now prepares the selected policy's real detour endpoint/dial grants
and consumes the same standard Stream/Datagram providers, persistent original
controllers, query cleanup receivers and Scope joins as Default DNS. Domain
VLESS/VMess/Trojan, Mieru and ordinary relay selection use host-aware Node
bootstrap validation instead of rejecting every configured detour. Literal
Direct and protocol donors with independent bootstrap use their existing actual
factory and original generations; this does not create a second DNS connector,
private runtime, synthetic business Session, or direct-network fallback.

Literal SOCKS no longer carries an unconditional static Node dependency. Its
dynamic domain BND capability remains on the same actual Host Node source with
original query joins and generation fences. A detour carrier resolving itself through its original Node query Scope is
rejected before starting another query. Donors requiring
that same Node resolution/ECH owner still require independent bootstrap; DoQ
detours, Apple process authorization and TEMP-WG-OUTER-UDP-01 remain unfinished.

Regression sources cover actual Direct UDP and SOCKS TCP Node wire I/O,
pending-query cancellation, original native receipts/Scope ACKs, domain gRPC
factory selection, and ordinary UDP domain BND with both original SOCKS TCP/UDP
controllers. Sources were not compiled or executed. No public configuration,
protocol wire shape, CLI/API/FFI, GUI/panel, commit or push change is included.


### TEMP-WG-OUTER-UDP-01: remove retired ownership scaffolding, debt remains open

The proxy-local PacketCarrierOwnerSlot, native UDP socket constructor and their
isolated tests are deleted. RawIpWireCarrier/PacketPathCarrier no longer project
native_owner, and LinkedEndpoint/EndpointPeerState no longer accept pre-opened
carrier objects or expose the old carrier-owner matching path. Actual outer I/O
continues through the same Source-declared standard Datagram/Stream recipe and
its existing registered wire, reconnect actor, controller book and providers.

Linked BuildNew retains only its actual binding, caller deadline/cancellation
and a candidate-owned cancellation fence. Virtual stacks and configured crypto
peers keep their distinct finite layout bounds, including inbound-only graphs
with zero client stacks. Linked shutdown consumes each original stack CloseReport;
it cannot manufacture native receipts from unused slot counters. The original
Source still separately confirms loan/view return, actual driver/reconnect Scope
joins/ACKs and every relevant native/controller receipt before replacement.

Regression sources preserve real pending Node DNS cancellation and original
stack joins, cover borrowed-wrapper fencing and zero-client-stack peers, and
prevent the deleted native-owner/injected-carrier entries from returning. The
existing linked/standalone/reconnect wire and original-close regression sources
remain. None was compiled or run in this batch. Formatting/static inspection is
not runtime qualification. The canonical lifecycle record and task cards now
distinguish historical 30-second overlap from current source; TEMP-WG-OUTER-UDP-01
is explicitly NOT closed. Apple authorization remains deferred. No V1 config,
wire capability, API/events, CLI/FFI or consumer project change is included.

2026-11-17 runtime follow-up: the selected native macOS default-stack candidate
now runs standalone/linked SOCKS UDP and SOCKS-to-SS paths, repeated MTU
replacement, actual outer-process reconnect, failed-bind recovery and pending
startup cancellation. Fixes retain the original owner/Scope/provider gates;
staged recovery generations take precedence over retired current generations
for the same configuration. Actual post-start device preparation shares the
phase cancellation instead of waiting for a withheld remote handshake.
Runtime stack sizes and close conditions are unchanged. Disconnect-window UDP
loss remains observable. See [the scoped runtime record](resource-configuration.md#default-stack-native-runtime-follow-up)
for the frozen binary/lock hashes and actual coverage. No code-level test
targets were executed. TEMP-WG-OUTER-UDP-01 is still explicitly NOT closed.


### Native DNS: remove the private connector/exchange chain and bind constrained UDP donors

Proxy construction no longer installs ProxyDnsOutboundConnector. Actual Query
and Node providers already own production DNS execution; the fake Session0 TCP
fallback, duplicate Service alias/error wrapper, packet-route DatagramExchange
SPI and RawIpDatagramOperation are deleted. The remaining runtime/dns_outbound
module is test-only. Native Stream/Datagram loans, original task/Scope ACKs,
actual shared pools, cancellation and independent native receipts remain with
the existing standard Host providers. The standalone zero-dns library connector
API and its standalone consumers remain available.

Native SOCKS/SS DNS UDP donors now retain the selected full dial policy. The
same Query owner declares its logical DNS destination under that exact policy,
while native TCP control/BND UDP and SS wire originals still come from their
actual owning roles. A non-default policy no longer forces these native
Datagram donors through Stream DNS merely because their logical grant was
missing. This does not widen relay grammar, DoQ detours or metadata/shared-pool
provider admission, and adds no second pool, executor or native ownership claim.

Regression sources extend the real SOCKS/SS UDP and applicable TCP-only-plugin
fixtures with IPv4/source-IP constraints, cancellation, exact original policy,
TCP/BND relationships, Query join/ACK and original native-close assertions.
Ordinary Direct and WG DNS fixtures also exercise the actual constructor
without replacing an installed compatibility connector. These sources were
not compiled or run. Other compatibility branches, Apple authorization and
TEMP-WG-OUTER-UDP-01 runtime qualification are not marked complete. V1 config,
API/events, CLI/FFI, protocol baseline and consumer projects are unchanged.


### Standard Datagram egress: move accepted and continuity callers to their actual native provider

Ordinary native Datagram peers, accepted Stream/MUX Datagram drivers, and
reconnectable Datagram actors now use the same HostBoundDatagramResources and
BoundOutboundDatagram contract as the existing granted raw-IP path. Their
already-installed dispatcher original retains the actual endpoint/native owner;
the existing registered caller drives the native future inline. No second
TaskScope, spawned driver, synthetic business identity or pool is added. The
legacy raw socket constructor/fallback is removed from production dispatch.
The obsolete automatic packet-session handler executor is deleted; the explicit
loop retained for old unit fixtures is test-only. Direct's stale removed DNS
DatagramExchange projection field is also removed.

The caller keeps its existing business routing/DNS/transparent-target decisions,
full dial policy, preferred source port, zero-length/multiple-target behavior,
reply guards, isolation and accounting. Continuity reattachments keep the first
dispatcher's port preference. A network change retires the old actual logical
association and native view, then re-binds the same business SessionId before
sending; no extra routed session or payload replay is introduced. Cleanup waits
for the actual caller join and consumes real native close and returned-view
observations independently. Existing raw-IP/TUN provider wiring is retained.

Regression sources cover real ordinary Direct and accepted SOCKS wire/control
traffic, full dial policy, multiple targets, empty packets, same original reuse,
network handover preserving business identity, and original native/view receipts
through the installed production cleanup owner. Existing real MUX/continuity
regressions remain. Per-client-stack queue limits remain on their real stack,
not reinterpreted as native-socket limits. No public schema, API/events, ABI,
protocol baseline or consumer project is changed.

This batch is source implementation only: no compile or test execution was
performed. Formatting and static inspection do not qualify runtime behavior.
Other private runtimes/compatibility consumers, Apple authorization and
TEMP-WG-OUTER-UDP-01 runtime qualification remain open; this does not mark the
whole refactor or its task cards complete.


### Native Packet and strict Flow conversion: use the installed original providers

Packet route selection now retains the exact installed role generation with an
actual ready Source provider. The original raw-IP/TUN main opens and drives that
standard Packet role with its real facts, memory view and opaque return cookie.
It no longer constructs a Direct/WireGuard compatibility operation and patches
in a role afterwards by tag. Native forwarding, opt-in ICMP address translation,
endpoint return-correlation admission, candidate ordering, fragmentation, hop
limits, rollback and existing Inner/Outer accounting keep their owning paths.

Strict `packet` TCP/UDP selection now consumes the same actual device Stream and
Datagram roles used by ordinary Flow, including linked and standalone WG. Those
roles open the existing client stacks under the original caller and transferred
user ledger. The private RawIpFlowSource/endpoint projection, RawIpPacketOperation,
PacketRouteOperations/PreparedPacketRouteOperation SPI, WireGuard claim/profile
executors, host policy stub and unused declaration-only graph are deleted. Old
unowned stack opens, local JoinSet constructors, Vec submissions and detached
route-reply pumps are excluded from production; explicit standalone unit bridges
remain under test-only sources. The actual pool's preparation, publication,
original retirement and native/Scope receipts are retained, without a second
pool, task owner or executor. Deferred Apple plugin compatibility is preserved.

Regression sources use actual published Sources for endpoint/group/policy
selection and exact provider identity; existing encrypted linked/standalone WG
wire fixtures also cover strict TCP/UDP/domain flows with their original close,
caller join and traffic assertions. The real Packet Source regression verifies
selection of its exact Packet generation. Tests that previously inferred a
provider from a cold claim now require the actual Source. No compilation or test
execution was performed. Exact-file formatting and source inspection are not
runtime acceptance. Apple authorization, TEMP-WG-OUTER-UDP-01 runtime acceptance,
other remaining compatibility domains and whole-refactor completion stay open.
No public schema, API/events, ABI, protocol baseline or consumer project changes
are included.


### Ordinary Direct UDP: remove its boxed adapter compatibility entry

Direct UDP inventory selection now transfers the Engine-selected tag, full dial
policy and policy generation directly to the existing dispatcher. It no longer
asks DirectAdapter to construct a boxed UDP operation (or an unused TCP
projection first). DirectUdpFlowOperation, its adapter UDP claim, the obsolete
claim generation field and the UDP controlled_native_coverage hook are removed.
Native gateway coverage follows the actual Direct selection and bound provider.

The dispatcher still uses the existing installed Host Bound provider. Its same
source validates the current published Host/plan, admitted business Session and
original peer/accepted caller; resolution, source-port preference, empty/multiple
target sends, policy isolation, accounting and network refresh of the original
SessionId keep the same execution and native/view/Scope ownership. No new
provider, task owner, socket group or fallback is introduced. The real Source
fixture now consumes inventory's actual selection and verifies the adapter has
no UDP capability; policy/mode and real wire/close regression sources cover the
new entry. These sources were not compiled or run. Direct TCP compatibility,
Apple process authorization, TEMP-WG runtime acceptance and the overall refactor
are not marked complete. Public schema, API/events, ABI and protocol baselines
are unchanged.


### Direct TCP: remove its claimed executor and production untracked fallback

Named and builtin Direct TCP select their actual standard Stream generation.
DirectTcpConnectOperation, DirectAdapter's executable claim, the Direct/virtual
claim inputs and runtime projections, and the TCP controlled_native_coverage
callback are deleted. The production Direct factory no longer has a
retain_legacy_calls switch: admitted Business, real ProbeCall and borrowed
Service callers use the existing controlled provider. The bare Proxy
connect_direct methods/opener are removed; the actual candidate scheduler,
complete dial policy, transparent-target DNS recovery, error observations and
original native/Scope ownership are retained. Explicit standalone library
DirectOptions::validate roles still delegate to their caller-supplied upstream.

Standard fixed-target Direct Datagram open also uses the same original controlled provider,
transferring that loan's actual TX/RX/control and one return barrier into the
standard session. Carrier borrowing keeps its Service identity restrictions.
The ordinary Direct UDP dispatcher still uses its existing Host Bound provider,
including empty/multiple targets and preferred ports. No independent native
owner, task Scope, pool or packet pump is added. Original returns, native close,
accepted/raw caller joins and host acknowledgement remain independent evidence.

### Qualified relay prefixes: retain actual original loans before compatibility receivers

A prefix made of actual standard donor roles now reacquires the exact weak
role generations and executes the existing standard Stream borrowing pipeline,
including Direct roots and socket/multiple-hop prefixes. Its original
accepted/raw/probe pending observer is installed before acquisition; internal
carrier framing does not invent a business Session. Configured node-name wire
forms, literal endpoint observations, full policies, non-replayable submitted
failures and single charging of donor/receiver Outer bytes are preserved.
Diagnostic work retains its existing health-recording policy. The returned view
keeps the actual LoanOwner; returning that view is not native-close evidence.
Explicitly retained process-compatible donors keep their current execution and
ownership until separately migrated; this does not qualify Apple authorization.

Production Query/Node and active ingress retain their existing original root
and standard loan methods. The obsolete synthetic Service connect/root wrapper,
raw open_root_stream and default bare service dialer now live only in explicit
standalone test fixtures. The original transport library fixtures retain their
own raw convenience calls outside production Proxy execution.

Regression sources cover real Direct listener forwarding with full policies,
half-close, exact native receipts, retired weak selection and the actual probe's
OS error cause; two/three-hop prefix fixtures use real accepted/raw callers,
authenticated wire peers, rejection without replay, exact accounting and
original caller/provider cleanup. Old tests which invented a compatibility
projection for already migrated protocols are replaced. No compile or test
execution was performed. Exact-file formatting/source checks cannot establish
runtime acceptance. Apple authorization, TEMP-WG-OUTER-UDP-01 runtime acceptance,
remaining compatibility responsibilities and the overall refactor stay open.
Public configuration, API/events, ABI and protocol baselines are unchanged.

Active ingress retains its actual controlled root provider in `service/ingress_root`; only its obsolete bare-stream fallback is test-only. Original grants, current role adoption, native DNS candidates and endpoint evidence remain on that production provider.

HTTP Forward exchanges now retain the original Engine admission returned by
prepare_session_with_ticket and pass its actual AdmittedBusinessDemand with
the Source's sequential accepted caller to standard Stream dispatch. This
preserves per-message identities, keep-alive, policies and bidirectional
accounting after removal of Direct's raw fallback, without a substitute caller,
Scope or native owner. The obsolete open_tcp_upstream convenience has no
production callers and is test-only; production MUX remains on its existing
standard accepted Source pipeline. Added regression source observes two real
Forward exchanges on the actual standard Direct native owner, distinct original
identities, exact byte accounting and matching original close receipts. This
source has not been compiled or executed.

Existing standard prefix callback APIs now transfer real Stream/Datagram donor
loans instead of executing a second connect/open path. The returned stream or
session retains the original LoanOwner/controller and caller pending ledger,
full binding and wire target, requested Datagram association, empty frames and
accounting. Parent and additional cancellation retain actual poll wakeups;
interrupted preparation requests stop through that same token. Half-close does
not cancel reads, and logical return is separate from native/Scope receipts.
The former prefix/compatibility executor is deleted.

Concurrent standard Source requests use the actual AcceptedTasks registrar and
original witnesses exclusively; their local JoinSet fallback is removed.
Sequential HTTP messages keep their original primary. The unused private tuple
packet carrier and non-socket managed Datagram resume/rebuild chain are deleted;
standard providers and protocol-library helpers retain their responsibilities.
The explicitly deferred SS process socket branch keeps its current owner/state.
Regression sources use real SOCKS TCP/BND UDP originals and accepted/raw callers
for callback framing, association/empty frames, half-close and explicitly pending
read/receive cancellation, plus two concurrent real VMess MUX -> Direct requests
and matching original close receipts. These sources were not compiled or run.

The public System TCP API now selects its actual standard factory/Source and
native TCP provider, preserving the listener-local destination and public
signature. Accepted work uses the original accepted graph and Node grants.
The private SystemTcpStack/JoinSet executor is removed; standalone stack-library
helpers remain. Pure API endpoint input survives run restart only after original
retirement. Source budget edits use actual idle/StopOld/native receipt gates and
rebuild the accepted graph; route reloads select current standard Node providers.
Node raw Stream/Datagram convenience execution is test-only, while the deferred
SS process path keeps its existing platform ownership.

The same original TUN blocking worker now retains operation/cleanup panics,
stops new work and the monitor, waits the original monitor join, and continues
closing its original route/PF/File/notification controllers. Only after positive
native cleanup does it resume the original panic into its actual Scope. A
cancelled/expired wait or diagnostic acknowledgement does not close those
originals. Dedicated helper actor and route cleanup responsibilities remain
separate. Regression sources cover real System/Node forwarding, half-close,
restart, budget and route replacement, and real route-monitor native cleanup
across worker panic and cancelled waiting. No compilation or test execution was
performed; the broader refactor and remaining responsibilities remain open.
Apple authorization and TEMP-WG-OUTER-UDP-01 runtime acceptance remain deferred.
No public configuration, API/events, ABI or pinned protocol baseline is changed.


### Standard Datagram Flow response ownership

Ordinary standard Datagram Flow replies now poll their original RX continuation
in the actual association driver instead of spawning one private JoinSet task
per packet. The same Host prepays the bounded continuation/table storage; each
read retains its original SessionId, association, destination and PacketBuffer
across outer-select cancellation. No replacement Scope, native grant or pool is
created. Exclusive response-lease return releases the original read/view only;
native provider closure and original Scope consumption remain separate gates.
The caller's cleanup does not wait for its own join before returning RX custody.

Ordinary response books no longer create a private task set. Explicitly deferred
SS process responses retain their old implementation and instantiate that set
only when actually used. The unreachable registered tuple branch/cache is
removed; tuple convenience execution, raw-IP RetainedTasks and TUN private task
sets are restricted to explicit standalone fixtures. Production TUN/device work
continues on its real Source registrars and standard providers.

Regression sources exercise public SOCKS -> VLESS/VMess MUX multi-target and
empty packets, unsolicited replies, actual pending-RX cancellation and Source
stop, matching original caller/native/Scope receipts and absence of a private
response task set. These sources were not compiled or run. Apple authorization,
TEMP-WG runtime acceptance and the overall refactor remain open. Public config,
API/events, ABI and pinned protocol baselines are unchanged.


### Standard Source TLS material, OCSP and candidate refresh ownership

VLESS/Trojan/VMess TCP TLS, VLESS/Hysteria2 QUIC and Hysteria2 HTTPS websites
now prepare passive material recipes through their actual standard factories.
Cold preparation does not read certificate/key/OCSP files or start workers. The
installed Source declares exact bounded File grants, loads the initial material
before listener start, and publishes each real refresh worker/witness in its
original finite TaskScope. Both Rustls and OpenSSL snapshots are passive; the
old production private refresh/OCSP holders and eager material-loader calls are
removed from these factory paths. Explicit standalone protocol-library loaders
retain their existing convenience behavior in separate library-only modules;
selected standard Sources cannot adopt them or fall back to them.

The repeatable File provider retains each actual PendingFileRead and blocking
JoinHandle across cancellation. Reacquisition follows the original join and
explicit native close disposition. Typed faults retain their original source
and actual Source ResourceFailure identity independently of positive closure
receipts. Blocking native file joins and file-close receipts are separate from
refresh-worker Scope joins. Files use a conservative finite internal 16 MiB
per-file bound; unified resource-limit configuration remains unfinished.

Automatic OCSP uses the real declared ComponentTargets provider over the
existing native TCP/DNS/candidate graph and original Source custody. The live
refresh witness and taskful weak registrar authorize acquisition; no independent
HTTP connection pool or replacement Scope is created. HTTP/1, verified HTTPS,
H2, issuer retrieval, redirects, POST handling, response bounds and the existing
20-second retrieval deadline remain supported. Redirects retire the previous
original before reusing native capacity. Connection futures run in the actual
refresh continuation; H2 helpers and native target actors use that Source's
finite Scope. Certificate reload and OCSP retrieval are independently polled
continuations in that original worker, preserving material rotation during a
withheld OCSP response. Dynamic Source service access does not qualify unrelated
ordinary catalog resources.

Transport retains the existing SNI/multi-certificate/CA issuance, ALPN, backend,
reload-interval and one-time-loading policies. Failed material refresh retains
last-good state; automatic staples survive replacement only for the same leaf.
The Source shutdown now progresses protocol and ancillary native owners together
and durably collects each result before another suspension, so a protocol error
or cancelled waiter cannot discard other originals' consumed receipts. The same
production candidate path also removes its one-task private DNS refresh JoinSet:
the existing caller drives the original continuation and retains its error or
original panic payload.

Regression sources cover actual granted File reads and cancelled native jobs,
both TLS backends with signed handshakes/last-good replacement, actual standard
TCP proxy forwarding and QUIC certificate rotation, issuer/redirect/staple wire
behavior, certificate rotation during explicitly pending original OCSP I/O
followed by Source stop, and
original candidate-caller/native/Scope identity. They have not been compiled or
run. Only touched-file formatting and source consistency were checked. No public
configuration shape, control API/event schema, FFI ABI or pinned protocol baseline
was changed. Apple authorization, TEMP-WG-OUTER-UDP-01 runtime acceptance and the overall
refactor remain open; this is implementation progress, not runtime acceptance.


### URLTest production scheduler on the original caller

Startup and configuration reload now install URLTest group continuations in
the existing orchestration caller. Parallel timer/manual-trigger futures retain
the same group runtime and call the actual Host ProbeCall / standard Stream
provider; no second executor, task owner or native provider is constructed.
The URLTest JoinSet, group task spawning, abort-on-reload chain and private
shutdown executor are removed. Pending work survives cancellation of the outer
select wait; explicit generation retirement destroys the original group futures
before installing replacements. Their existing coalesced ProbeOriginal waiter
requests cancellation of the same actual Host call. Logical waiter return and
trigger removal remain distinct from actual native closure and Scope receipts.

Scheduled/startup probes, parallel groups, manual trigger coalescing, probe
limits, policy publication and original errors remain supported. A panicking
continuation retains its original payload rather than fabricating a task join
error. Regression sources drive real pending socket I/O in the same registered
caller, cover completion and cancellation, and consume matching original
controller/Scope receipts; they also retain original panic identity. Existing
production URLTest forwarding/manual/reload regressions remain in place.

No compilation or test execution was performed. Touched-file formatting and
source consistency checks do not establish runtime acceptance. Apple process
authorization, TEMP-WG-OUTER-UDP-01 runtime acceptance and the broader refactor
remain open. No public config/control schema, FFI ABI or protocol baseline is
changed.


### VMess/Trojan ordinary Browser WS: actual standard Source and carrier owner

Ordinary browser-compatible VMess/Trojan WS configurations now select actual
protocol-owned standard Stream/Datagram factories with a declared Browser Source
dependency. Protocol constructors retain authentication and framing; transport
owns the browser channel, original accepted loan and finite per-call custody.
The selected path no longer enters the ordinary native TLS/WS compatibility
stack, which previously ignored its BrowserDialer settings. Failed selected
preparation does not retry through that native path.

The Browser registry and roleless ProviderFactory move from VLESS-private code
to neutral transport. VLESS retains a protocol-library reexport and its existing
specialized standard WS/XHTTP owners. One actual registry in the compiled
assembly and one canonical namespace share equal listener settings across
protocols. The old VLESS registry/provider implementation files are deleted.
The existing public loopback server and explicit standalone library capability
remain available; their convenience runtime is not a production fallback.

Before acquisition, the same installed per-call controller retains its original
Root reservation, setup witness and sealed Source lineage. Original received
setup failures, failed registration, abandoned delivery and cancellation remain
owned until their actual actor/Source/controller evidence settles. Unique
Stream/Datagram custody retains the real LoanOwner; logical return, native
closure and Scope joins remain independent. Finite budgets reuse existing
native-stream limits, with two setup/driver slots per original and the existing
Source listener/peer limits. No unified budget configuration is claimed.

Browser-inexpressible native Host/headers/TLS profiles, MUX and unqualified
associated-prefix combinations retain their existing compatibility behavior.
They remain implementation debt, not newly rejected configurations or completed
Browser migration. Cross-protocol listener settings participate in authoritative
config collision validation, including sharing equal settings.

Regression sources cover actual ordinary Proxy -> Browser control WebSocket ->
VMess/Trojan remote framing, TCP and UDP payloads, verified TLS to the Trojan
remote, reused original provider generations, distinct accepted originals, and
matching retained original controller/Source/Scope receipts. External browser
protocol agents are fixtures, not evidence of running a real browser or its
JavaScript. Recipe lifetime, listener sharing/collision and unqualified-profile
selection sources are included. No compilation or test execution was performed.
Apple authorization, TEMP-WG-OUTER-UDP-01 runtime acceptance and the overall
refactor remain open. Public config/control schema, FFI ABI and pinned protocol
baselines are unchanged; native listener claims now include the actually selected
cross-protocol Browser configuration.


### VMess/Trojan Browser Stream carrier execution

The actual standard Browser Stream roles now implement connect_carrier, closing
the gap between their selected role and the previous default Unsupported entry.
The same original Browser Source loan is transformed by protocol-owned framing;
a prepaid logical controller keeps its real lower LoanOwner, sealed origin and
close receipt. Ordinary and borrowed Trojan execution share one framing/submit
implementation; VMess reuses its existing submit path. Full dial policy, actual
Service caller, accounting and deferred peer confirmation remain intact. No
new native socket, runtime, business Session or compatibility retry is created.

Regression source adds real Proxy -> Browser VMess/Trojan -> SOCKS5 relay
forwarding and the matching original carrier/Source/Scope receipts, alongside
ordinary TCP/UDP behavior. These sources were not compiled or run. This does
not complete Browser MUX/custom native profiles, unify resource-limit config,
qualify unrelated donor graphs or close Apple/TEMP-WG runtime acceptance.

### macOS route acquisition intents and legacy recovery

Peer repair and Capture installation now persist a separate pending intent
before the system route operation, and confirm installation after success.
Interrupted/failed outcomes remain pending; they never grant delete authority
or disappear during ordinary journal cleanup. Journal writes sync their file
and, on Unix, the renamed parent directory before returning.

Old records with zero interface index or missing IPv4 capture gateway remain
unknown. Recovery never substitutes current interface identity or adopts a
matching route. Both old records and pending acquisitions retire automatically
only after route-table readback confirms absence. Otherwise the existing TUN
error/status reports TUN_ROUTE_RECOVERY_REQUIRED with the retained path/prefix,
observations and recovery steps in release/tun-route-recovery.md. Known route
cleanup still progresses independently; unresolved metadata remains retained.

Regression sources cover durable intent before mutation, failed persistence,
interrupted/failed mutation, old-schema recovery, preserved foreign routes and
retry after external cleanup. Table fixtures prove policy only, not native close.
No compilation, tests, privileged route mutation or runtime acceptance was run.
Public control/config schema and FFI ABI are unchanged. Apple authorization and
TEMP-WG running acceptance remain open.

The consolidated production path applies exact local-address filtering in the
existing System TUN Source route worker, including live discovery/reconciliation.
Both retained installation variants keep their original lease/File controller
before route mutation. New journal strings/intent rows use the same admitted
metadata owner; confirmation moves the original paid row. Durable writes and
parent-directory sync reuse that Source's actual transient File slot, retaining
operation failures and explicit native close outcomes. No legacy TUN runner or
bare production File fallback is reintroduced. Added regression sources cover
new-field decoding/credit return and original directory-sync retirement; they
have not been compiled or run.


### VMess/Trojan Browser MUX and native-profile standard execution

Browser-compatible MUX now declares the actual neutral raw Browser factory as
a dependency of its existing protocol-owned MUX pool. The raw owner installs
its real weak generation, retained Source originals and finite setup/driver
budget. The upper pool borrows the actual original StreamLoan, retaining its
controller and same-Scope MUX driver. Full profile/cache identity remains shared
with reconstructed UDP callers. Both ordinary and compatibility consumers consult
the installed pool's actual layered-stream dependency before applying TLS/WS,
preventing a second transport handshake after a Browser handoff.

Profiles requiring native Host/headers/TLS options preserve their previous
native wire behavior through explicit protocol-owned standard constructors.
Native options remain intact and use existing File/native/Scope owners. This is
cold executor selection, never a retry after a selected Browser Source fails.
Browser listener collision validation now includes the real MUX listener.

Production regression sources exercise VMess/Trojan TCP/UDP over one real
Browser MUX original, independent logical streams, matching lower Source/native/
Scope receipts, and native custom TLS/WS forwarding without a browser agent.
They have not been compiled or run. Remaining associated-prefix combinations,
VM process ownership and complete runtime qualification stay open.

### TLS material File policy and optional VMess TLS

Certificate/key/OCSP source readers now consume the existing
runtime.file_read_max_bytes setting. Omission preserves their existing 16 MiB
limit while ordinary File readers keep their 8 MiB default. Each actual passive
plan freezes its bound before Source binding; declarations, initial reads and
refresh use that same bound. A changed effective limit rebuilds affected TLS
Sources through the existing transaction. The original File native-close and
blocking-job receipts remain independent from refresh-worker Scope joins.

The previous TLS migration accidentally required TLS for VMess raw/WS/h2c
inbounds. TLS is optional again: plain and TLS sources share the same scoped
gRPC helper and original accepted caller. No unowned binder or worker returns.
Regression sources cover actual configured File bounds and affected-source
classification, alongside real plain Browser/MUX and signed TLS forwarding.
Only touched-file formatting/source checks are intended here; compilation,
tests, privileged and low-resource runtime acceptance remain unperformed.

### macOS plugin VM choice withdrawn; native behavior retained

On 2026-11-16 the owner withdrew the earlier Linux VM choice. A mandatory VM
would change deployment and require Linux builds of existing native plugins,
which is outside the intended lifecycle/ownership refactor. The uncommitted VM
source and regression sources were archived outside the checkout; their module
export and added dependency were removed. No plugin image/container was built
or run, and no VM provider had reached the production catalog.

At withdrawal, macOS retained its configured native plugin behavior and
compatibility ownership pending the native migration recorded below. VM execution, Linux plugin
rebuilds, Apple Developer enrollment and Endpoint Security authorization are not
prerequisites. Direct-child reaping, Stream/Datagram native close and Scope joins
remain explicit facts; no arbitrary descendant-containment receipt is implied.
Windows Job Object and Linux native providers are retained. See
release/macos-plugin-lifecycle.md. Neither native migration nor
TEMP-WG-OUTER-UDP-01 runtime qualification is marked complete.

### Native macOS plugins and retirement of executable compatibility projections

The macOS plugin production path now uses a platform-owned native Child under
the existing ComponentFactory/Process/Stream/Datagram host. Command, arguments,
environment, readiness, TCP/UDP framing, half-close and protocol-owned replay
state remain native. ProcessChildClosed attests the actual reaped child and its
original actor join, independently of derived socket/user receipts; it does not
claim arbitrary descendant containment. Linux/Windows keep their existing
ProcessTreeClosed backends. No VM or Apple authorization is required.

The last SS socket TCP/UDP executors, executable protocol claimer registration,
private Datagram resume manager, prepared operation SPIs, recursive relay with
Session0 and compatibility stream facade are removed. Ordinary, nested and DNS
callers select actual standard roles and retain original loans/controllers.
Block remains an engine route fact. Protocol-library convenience APIs remain
separate. Health/error completion follows the actual attempt; tests no longer
use a Block result as a successful connection probe.

The existing process_max_jobs and process_max_jobs_per_instance fields now cover
macOS plugin children and TUN helpers in one retained root, including pending,
failed and retiring work. Defaults remain 64 total and one per instance. These
are job limits, not OS thread/PID/descendant limits. Warm limit changes retire the
actual old originals and Scope ACKs before the same root installs the new cap.
No second helper budget, eager plugin launch or configuration-shape change is
introduced. Existing File/TLS policy and Stream/MUX/task-root limits remain
authoritative.

Source/format checks only: no compilation, tests or runtime acceptance are
claimed. Whole resource-configuration closure and TEMP-WG-OUTER-UDP-01 runtime
acceptance remain open.

### Resource configuration and control/metering source review

UDP upstream idle policy now follows the published Engine configuration for
existing clones and subsequent activity. Status and guarded control output use
the same captured snapshot as their revision. Explicit library builder
overrides keep their existing behavior; uncommitted or rejected candidates do
not install their timeout. Checked scheduling preserves very large accepted
timeouts without monotonic-clock overflow; unschedulable expiry never returns
an association slot or implies original closure.

Application event-network preparation now includes shared component-task total
changes as well as carrier totals. The original Epoch's native controllers,
Scope joins and ACKs retire before the Host installs either replacement
policy. Target delivery remains paused under the same accepted application
attempt, with its existing failure and compensation semantics.

The configuration/owner paths and HTTP/IPC/gRPC/embedded/Engine-only FFI and
metering consumer scopes are recorded in resource-configuration.md. This is a
source review with regression sources, not compiled or runtime-qualified
closure. No configuration fields, control wire schema, FFI ABI, VM or Apple
authorization prerequisite are added. TEMP-WG runtime acceptance stays deferred.

### Windows native TUN request names

The Rust-only `OwnedWintunRequest::Create::name` and `Existing::interface`
fields now share `Arc<str>` values with the original `PacketDeviceBinding`.
Rust callers supplying `String` values can convert them with `Into::into`.
Configuration and control wire shapes, the original SDK task and its native
close requirements are unchanged.
