# 协议解析扩展指南

Wirefin 的协议解析层位于 `crates/wirefin-protocol`，遵循**零拷贝、精确字节偏移、无 `unsafe`** 的原则，所有解析结果统一按 `L7 → L4 → L3 → L2 → L1` 输出，以便桌面端和 Hex+ASCII 视图双向联动高亮。

## 新增一个协议的步骤

1. **定义层级结构与字段偏移**
   - 在 `crates/wirefin-protocol/src/` 下新增模块（例如 `quic.rs`、`http2.rs`）。
   - 解析函数接收原始报文切片 `&[u8]` 和该层起始偏移 `base_offset: usize`。
   - 每个 `LayerField` 必须填写精确的 `ByteRange { start, end }`，指向原始帧 `raw_bytes` 中的绝对字节区间。

2. **在 `wirefin-core` 注册协议枚举**
   - 如需在 UI 筛选栏或 AI 摘要中识别新协议，在 `crates/wirefin-core/src/model.rs` 的 `AppProto` 中补充变体与 `label()`。

3. **挂载到协议分发器**
   - 在 `crates/wirefin-protocol/src/lib.rs` 中根据端口/魔数调用新解析器，把产出的 `ProtocolLayer` 插入对应层级位置（保证最终顺序为 `L7 → L1`）。

4. **接入会话分析器（可选）**
   - 如需独立 Stage 折叠或请求/响应配对，在 `crates/wirefin-analyzer/src/engine.rs` 中补充对应的 `StageKind` 归类逻辑与 `pair_id` 配对规则。

5. **补齐单元测试**
   - 使用真实或最小化的字节夹具编写单元测试，校验：
     - 解析不 panic（含截断报文、畸形长度字段）；
     - 每个关键字段的 `ByteRange` 与原始字节切片严格对齐；
     - `rustc --edition 2024 --test -D warnings` 与 `cargo test -p wirefin-protocol` 全部通过。
