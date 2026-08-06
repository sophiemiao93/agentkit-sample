# 企业 Python Web 服务 PR Code Review 规范

> 适用范围：所有 Python Web 服务（Django / Flask / FastAPI / Starlette 等）的 PR diff 评审。
> 评审范围限定：正确性、边界条件、金额计算、异常处理、超时、并发安全、测试质量。
> 每条发现必须包含以下字段：**严重级别（Severity）**、**文件路径（File）**、**行号（Line）**、**风险描述（Risk）**、**最小修复建议（Fix）**。

---

## 严重级别定义

| 级别 | 标签 | 含义 | 合并阻塞 |
|------|------|------|----------|
| S0 | `🔴 BLOCKER` | 必然导致数据错误、资金损失、服务宕机或安全漏洞 | 必须修复 |
| S1 | `🟠 CRITICAL` | 高概率在特定输入/流量下触发严重故障 | 必须修复 |
| S2 | `🟡 MAJOR` | 边界场景下功能异常、错误吞掉、超时不生效等 | 必须修复 |
| S3 | `🟢 MINOR` | 代码健壮性不足、测试缺失、潜在性能问题 | 建议修复 |
| S4 | `🔵 INFO` | 风格/可读性问题，不影响正确性 | 可选 |

---

## 1. 正确性（Correctness）

### 1.1 逻辑错误

| # | 检查项 | Severity |
|---|--------|----------|
| C-01 | 条件分支中 `and/or` 优先级错误、运算符误用（`==` vs `is`、`== None` 应为 `is None`） | S0–S1 |
| C-02 | 布尔表达式取反错误（尤其德摩根律、`not (a and b)` 写成 `not a and not b`） | S1 |
| C-03 | 循环变量在闭包/异步回调中被延迟绑定捕获 | S2 |
| C-04 | 可变默认参数 `def f(items=[])` 导致状态跨调用共享 | S1 |
| C-05 | `datetime` 使用 naive 对象跨时区存储或比较 | S1 |
| C-06 | 枚举比较使用硬编码字符串/整数而非枚举成员 | S2 |
| C-07 | ORM 查询中 `filter` 条件缺失导致全表更新/删除（`update()`/`delete()` 无 `where`） | S0 |
| C-08 | 分页参数未校验导致 `limit` 为 0 或负数时返回全量数据 | S1 |

**发现模板：**

```
- **Severity**: S1 🟠 CRITICAL
- **File**: `src/services/order.py`
- **Line**: L142
- **Risk**: `update()` 调用未传入 `filter` 条件，将更新全表 `status` 字段，触发批量数据错误。
- **Fix**: 增加 `.filter(id=order_id)` 作为 `update()` 的前置条件，并在 CI 中启用 `django-safedelete` / `sqlparse` 规则。
```

### 1.2 数据与序列化

| # | 检查项 | Severity |
|---|--------|----------|
| C-09 | JSON 序列化时 `default=str` 隐式转换 `Decimal`/`datetime` 导致精度丢失或格式不一致 | S1 |
| C-10 | Pydantic/Marshmallow 模型字段声明为 `float` 接收金额 | S0 |
| C-11 | ORM 模型 `to_dict()` 直接暴露敏感字段（密码、密钥、内部 ID） | S1 |
| C-12 | 反序列化外部输入未做白名单校验（`**kwargs` 透传到模型构造） | S1 |

---

## 2. 边界条件（Boundary Conditions）

| # | 检查项 | Severity |
|---|--------|----------|
| B-01 | 数值类型未检查上下界（负数、零、最大值溢出） | S1 |
| B-02 | 字符串/列表为空时直接 `[0]`/`.split()[0]` 触发 `IndexError` | S2 |
| B-03 | 分页 `offset` 为极大值时性能退化或未返回空列表 | S2 |
| B-04 | 日期范围查询中 `end_date < start_date` 未提前返回空结果 | S2 |
| B-05 | ID/编码类字段长度截断后写入（`varchar(32)` 但代码未截断） | S2 |
| B-06 | 嵌套 `dict.get()` 链式调用中中间层为 `None` 触发 `AttributeError` | S2 |
| B-07 | 批量操作空列表直接传入 `in_()` 导致 SQL 语法错误或全表扫描 | S1 |
| B-08 | 文件上传/下载未校验大小为 0 或超过上限 | S2 |
| B-09 | 枚举/状态机非法状态转移未校验（如已支付订单再次扣款） | S1 |
| B-10 | 重试次数为 0/负数时行为不符合预期 | S3 |

**发现模板：**

```
- **Severity**: S2 🟡 MAJOR
- **File**: `src/api/v1/orders.py`
- **Line**: L87
- **Risk**: `order_ids` 为空列表时，`query.filter(Order.id.in_(order_ids))` 生成 `IN ()`，在部分数据库驱动中抛 SQL 语法错误；若 ORM 静默忽略则返回全表。
- **Fix**: 在查询前增加 `if not order_ids: return []` 短路返回。
```

---

## 3. 金额计算（Monetary / Financial）

> 金额相关问题一律不低于 S1。

| # | 检查项 | Severity |
|---|--------|----------|
| M-01 | 使用 `float` 存储或计算金额（应统一使用 `Decimal`） | S0 |
| M-02 | `Decimal` 运算未指定 `quantize` 精度，导致小数位膨胀 | S1 |
| M-03 | 除法未设置 `ROUND_HALF_UP` 或正确舍入模式 | S0 |
| M-04 | 汇率换算缺少精度保留策略，链式乘除累积误差 | S0 |
| M-05 | 金额单位混用（元 vs 分）且无字段命名后缀（`_cents`/`_yuan`） | S0 |
| M-06 | 数据库存储字段为 `float`/`double` 而非 `Numeric(precision, scale)` | S0 |
| M-07 | 金额合计/对账逻辑未做 `sum` 与明细校验 | S1 |
| M-08 | 退款金额超过原订单实付金额未校验 | S0 |
| M-09 | 优惠券/折扣叠加后金额为负数未拦截 | S0 |
| M-10 | 手续费、税费计算顺序错误（先扣税再打折 vs 先打折再扣税） | S1 |
| M-11 | 跨币种比较未统一换算基准货币 | S1 |
| M-12 | `Decimal("0")` 与 `0`/`0.0` 等值比较时类型不一致导致 `==` 为 `False` | S2 |

**发现模板：**

```
- **Severity**: S0 🔴 BLOCKER
- **File**: `src/services/payment.py`
- **Line**: L53
- **Risk**: `amount = price * quantity` 中 `price` 为 `float` 类型，浮点误差将导致扣款金额出现厘级偏差，累积后产生资金不平。
- **Fix**: 将 `price`、`amount` 全部改为 `Decimal` 类型，数据库字段迁移至 `Numeric(18,2)`；乘法后执行 `.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)`。
```

---

## 4. 异常处理（Exception Handling）

| # | 检查项 | Severity |
|---|--------|----------|
| E-01 | 裸 `except:` 或 `except Exception:` 吞掉所有异常且未记录日志 | S1 |
| E-02 | 捕获异常后仅 `pass` 无日志、无 metrics、无重新抛出 | S1 |
| E-03 | 捕获过宽异常（如 `except Exception`）后返回业务默认值，掩盖真实错误 | S2 |
| E-04 | 在 `except` 块中再次抛出时丢失原始栈（`raise e` 应为 `raise`） | S2 |
| E-05 | `finally` 块中执行可能失败的操作（如关闭连接）未二次保护 | S2 |
| E-06 | 外部调用（HTTP/RPC/DB）异常未分类处理（网络错误 vs 业务错误） | S2 |
| E-07 | 自定义异常继承自 `BaseException` 而非 `Exception`，导致无法被正常捕获 | S2 |
| E-08 | API 层未捕获业务异常直接透传框架默认 500，泄露内部堆栈 | S2 |
| E-09 | 事务中异常未触发回滚，或回滚后未重新抛出导致后续逻辑继续执行 | S1 |
| E-10 | 日志记录异常时未使用 `logger.exception()` 导致堆栈丢失 | S3 |
| E-11 | 并发场景下 `asyncio.CancelledError` 被 `except Exception` 吞掉 | S1 |
| E-12 | 重试逻辑对不可重试异常（4xx 业务错误、鉴权失败）也进行重试 | S2 |

**发现模板：**

```
- **Severity**: S1 🟠 CRITICAL
- **File**: `src/clients/user_service.py`
- **Line**: L98
- **Risk**: `except Exception: pass` 吞掉用户服务调用失败，上游将收到 `None` 并继续执行支付流程，导致空用户下单。
- **Fix**: 缩小捕获范围至 `requests.RequestException`，记录 `logger.exception(...)`，向上抛出 `UserServiceUnavailable` 自定义异常。
```

---

## 5. 超时控制（Timeout）

| # | 检查项 | Severity |
|---|--------|----------|
| T-01 | HTTP 请求（`requests`/`httpx`/`aiohttp`）未设置 `timeout` 参数 | S0 |
| T-02 | 数据库连接/查询未设置 `statement_timeout` 或连接池超时 | S1 |
| T-03 | Redis/缓存操作未设置超时，阻塞导致请求堆积 | S1 |
| T-04 | 消息队列消费/发送未设置超时 | S2 |
| T-05 | 异步任务（Celery/RQ/ARQ）未设置 `soft_time_limit`/`time_limit` | S1 |
| T-06 | gRPC/Thrift 调用未传 `timeout`/`deadline` | S1 |
| T-07 | 超时时间硬编码在业务代码中而非配置中心/常量 | S3 |
| T-08 | 重试间隔无退避策略或最大重试等待时间过长导致请求雪崩 | S2 |
| T-09 | 外层超时小于内层超时（如 API Gateway 30s 但内部 HTTP 客户端 60s），内层请求无法及时取消 | S1 |
| T-10 | 超时后资源未清理（连接未关闭、锁未释放、部分写入未回滚） | S1 |

**发现模板：**

```
- **Severity**: S0 🔴 BLOCKER
- **File**: `src/clients/payment_gateway.py`
- **Line**: L34
- **Risk**: `requests.post(url, json=payload)` 未设置 timeout，第三方支付网关抖动时工作线程将无限阻塞，耗尽 WSGI/ASGI 线程池导致全站不可用。
- **Fix**: 增加 `timeout=(connect_timeout, read_timeout)`，建议连接 3s、读取 10s；超时后触发熔断并返回标准化错误。
```

---

## 6. 并发安全（Concurrency）

| # | 检查项 | Severity |
|---|--------|----------|
| CC-01 | 全局/类级可变变量（`dict`/`list`/`set`）在多线程/多协程中读写无锁保护 | S1 |
| CC-02 | 数据库"查询后更新"模式（check-then-act）无行锁/乐观锁，导致超卖或重复扣款 | S0 |
| CC-03 | 使用 `threading.Lock` 在异步代码中阻塞事件循环 | S2 |
| CC-04 | 异步代码中调用同步 IO（`requests`、同步 ORM 操作）未放到 `run_in_executor` | S1 |
| CC-05 | 连接池在多线程/多协程下共享但非线程安全（如某些旧版 `mysqlclient` 用法） | S1 |
| CC-06 | 缓存击穿热点 key 未加互斥锁/单飞机制（singleflight），导致缓存雪崩时 DB 被打穿 | S1 |
| CC-07 | 分布式锁设置了超时但业务执行可能超过超时时间，锁自动释放导致并发问题 | S1 |
| CC-08 | 分布式锁释放未校验持有者标识（释放了其他线程的锁） | S0 |
| CC-09 | 异步任务幂等性缺失，消息重复消费导致重复扣款/重复发货 | S0 |
| CC-10 | `asyncio.gather()` 未设置 `return_exceptions=True` 时任一子任务失败导致全部取消但资源未清理 | S2 |
| CC-11 | 信号量/限流器未正确释放（异常路径绕过 release） | S2 |
| CC-12 | 使用 `datetime.now()` 在并发测试中不可复现；应注入时钟 | S3 |
| CC-13 | Celery 任务 `acks_late` 但无幂等保护，worker 被 kill 后重复执行 | S1 |

**发现模板：**

```
- **Severity**: S0 🔴 BLOCKER
- **File**: `src/services/inventory.py`
- **Line**: L67
- **Risk**: 扣减库存逻辑为"先查 `stock >= quantity` 再 `update stock = stock - quantity`"，并发下两个请求同时通过检查，导致超卖。
- **Fix**: 使用 `UPDATE inventory SET stock = stock - :qty WHERE id = :id AND stock >= :qty` 原子更新，通过 `rowcount` 判断是否扣减成功；或对记录加 `SELECT ... FOR UPDATE` 行锁。
```

---

## 7. 测试质量（Testing）

| # | 检查项 | Severity |
|---|--------|----------|
| TS-01 | 新增核心业务逻辑（支付、退款、对账、状态机转移）无单元测试 | S1 |
| TS-02 | 金额计算逻辑缺少边界测试（零值、负数、精度舍入、币种换算） | S1 |
| TS-03 | 异常路径未测试（外部依赖超时、返回 5xx、返回空） | S2 |
| TS-04 | 并发场景无测试（超卖、重复提交、分布式锁） | S2 |
| TS-05 | 测试使用 `float` 断言金额（应使用 `Decimal("0.01")` 精确断言） | S1 |
| TS-06 | 测试依赖外部网络/真实第三方服务，未 mock | S2 |
| TS-07 | 测试用 `datetime.now()`/`uuid4()` 等不确定值导致偶发失败，未使用 freezegun/faker 固定 | S3 |
| TS-08 | 测试仅断言"不抛异常"而未校验返回值/副作用 | S3 |
| TS-09 | 事务相关测试未验证回滚行为（异常后 DB 状态是否正确） | S2 |
| TS-10 | 新增 API 端点缺少 happy path + 至少 3 个异常路径测试 | S2 |
| TS-11 | 测试中存在 `print`/`pdb` 调试残留 | S4 |
| TS-12 | 集成测试未清理数据导致测试间相互污染 | S3 |
| TS-13 | 参数化测试未覆盖典型边界值：空、零、最大值、非法类型 | S2 |

**发现模板：**

```
- **Severity**: S1 🟠 CRITICAL
- **File**: `tests/services/test_refund.py`
- **Line**: L0
- **Risk**: 新增的退款逻辑 `src/services/refund.py:42-88` 无任何单元测试覆盖，金额超退、重复退款等边界场景无防护。
- **Fix**: 补充测试用例：(1) 正常退款成功；(2) 退款金额 > 实付金额应拒绝；(3) 已退款订单再次退款应拒绝；(4) 支付网关超时应触发补偿。
```

---

## 评审输出格式

所有 PR 评审意见必须以以下 Markdown 结构逐行评论于对应 diff hunk：

```markdown
### [S{level} {emoji} {label}] {short_title}

- **Severity**: S{level} {emoji} {label}
- **File**: `path/to/file.py`
- **Line**: L{line_number}
- **Risk**: {一句话说明最坏情况下的影响，含触发条件}
- **Fix**: {给出最小可落地修复方案，可附伪代码或 diff 片段}
```

### 评审流程

1. **Diff 过滤**：仅评审本次 PR 变更行及其上下文（±3 行），不扩大到历史代码。
2. **金额优先**：M 系列检查项先行，任何 S0 问题立即标记 BLOCKER。
3. **Checklist 顺序**：正确性 → 边界条件 → 金额 → 异常 → 超时 → 并发 → 测试。
4. **聚合评论**：同一根因导致的多处问题合并为一条评论，标注所有相关行号。
5. **禁止臆测**：无法从 diff 确认的问题标记为 `❓ QUESTION`，以提问形式提出，不设严重级别。

```markdown
### [❓ QUESTION] {short_title}

- **File**: `path/to/file.py`
- **Line**: L{line_number}
- **Question**: {描述需要作者澄清的点}
- **Context**: {说明为什么需要确认}
```
