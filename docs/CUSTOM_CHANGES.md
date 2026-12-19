# v13.0.0 custom 同步记录

固定上游基线为 `v13.0.0`（`9db7a08c5872152c8cac53717cefbc58c6e42acd`）。

## 上游已覆盖的旧 v12 定制

- kprobe 注册失败回滚、ADSP 读写错误码透传，以及卸载时禁用钩子并等待在途调用排水，由 [uvctl.c](../内核源码/uvctl.c) 的 v13 实现处理。
- 默认 Mode A1 只使用关机电压投票，首次启用无需加载内核模块或写芯片。初始化和恢复共用 [service.rs](../src/rust/service.rs) 的 Rust 主控，配置更新与恢复使用同一把进程锁。
- v12 壳脚本中的恢复编排、`skip` / `restore_verified` 标记与外部备份目录清理流程已由 Rust 的 `state.conf`、即时卸载和单行救援文件机制替代。仍缺少的校验保留在以下恢复路径中。

## 本轮保留的安全增量

| 增量 | 位置 | 行为与边界 |
| --- | --- | --- |
| 单键策略备份与恢复 | [config.rs](../src/rust/config.rs)、[sys.rs](../src/rust/sys.rs)、[service.rs](../src/rust/service.rs) | 用 Binder 读出并备份原键值，写入后回读校验。旧 `existed` 只从模块的 `devicepolicy.orig.xml` 读取单键，解析失败保留状态和备份。系统策略 XML 由系统服务管理。Binder 没有删键接口，原键缺失且当前键存在时用 `false` 恢复默认语义。卸载中的策略恢复失败记警告后继续清理。 |
| 未知电压拦截 | [service.rs](../src/rust/service.rs) | 普通恢复要求可读电压且达到回写目标加 `50 mV`。缺失时返回 `vbat_unknown_for_hw_restore`，显式强制恢复可跳过电压门槛。 |
| Mode B 写前备份与恢复直读 | [service.rs](../src/rust/service.rs)、[sys.rs](../src/rust/sys.rs) | 写芯片前确认原厂值在 `2400–4500 mV` 且成功写入 `state.conf`。文件同步或 Linux 父目录同步报错时跳过写芯片。恢复先直读，已达到原厂值则跳过重复写入。原生投票回退后，内核直读到不符时保留 `HW_DIRTY`。内核未加载或直读不可用时，以原生通道执行成功作为恢复依据。 |
| 残留恢复入口与提示 | [app.js](../模块源目录/webroot/app.js)、[项目文档](../项目文档.md) | 停用或原厂模式仍有芯片或策略残留时显示「待完成恢复」并提供恢复按钮。芯片待恢复且电池电压不可读时，确认弹窗用琥珀色说明拦截原因。 |
