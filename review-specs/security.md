# 企业 Python Web 服务安全代码评审规范（PR Server SPEC）

> 适用范围：PR diff 中涉及 HTTP 入口、数据持久化、外部调用与依赖变更的代码评审。每条发现必须包含：**严重级别 / 文件 / 行号 / 攻击路径 / 最小修复建议**。严重级别定义：`Critical`（可直接 RCE / 大规模数据泄露）、`High`（可越权访问敏感数据或执行未授权操作）、`Medium`（可造成信息泄露或有限越权）、`Low`（加固缺失，需配合其他漏洞利用）、`Info`（最佳实践建议）。

---

## 1. 输入验证（Input Validation）

### IV-01：缺失请求体/查询参数类型与边界校验
- **严重级别**：High
- **触发条件**：diff 中新增/修改的视图函数/路由处理器直接使用 `request.json`、`request.data`、`request.args.get()`、`request.form` 中的字段，未经过 Pydantic/Marshmallow/Serializer Schema 校验，或未对字符串长度、数值范围、枚举值做约束。
- **攻击路径**：攻击者提交超长字符串 → 后端日志/数据库字段溢出 → 日志注入或数据库异常信息泄露；提交非预期类型 → 反序列化异常或下游业务逻辑绕过。
- **最小修复建议**：使用 `pydantic.BaseModel` 或 DRF Serializer 对所有入参做显式 Schema 声明，对字符串加 `constr(max_length=...)`，数值加 `confloat/int(ge=..., le=...)`，枚举字段用 `Literal[...]` 或 `Enum`；校验失败统一返回 400，禁止向客户端回显原始异常堆栈。

### IV-02：路径穿越（Path Traversal）
- **严重级别**：Critical
- **触发条件**：diff 中将用户可控的文件名、路径片段拼接进 `open()`、`os.path.join()`、`Path()`、`send_file()`、`static_file()` 调用，未做 `os.path.realpath()` 基目录比对。
- **攻击路径**：`GET /download?file=../../etc/passwd` → `open(base_dir + "../../etc/passwd")` → 读取服务器任意文件。
- **最小修复建议**：对拼接结果执行 `resolved = (base_dir / user_path).resolve()`，断言 `resolved.is_relative_to(base_dir)`；禁止直接拼接，统一走白名单映射（`id → 真实路径`）。

### IV-03：反序列化不可信数据
- **严重级别**：Critical
- **触发条件**：diff 中出现 `pickle.loads()`、`yaml.load()`（未指定 `SafeLoader`）、`marshal.loads()`、`shelve` 对外部输入（HTTP body、消息队列、缓存、用户上传文件）的反序列化。
- **攻击路径**：攻击者构造恶意 pickle payload → 触发 `__reduce__` → 服务端 RCE。
- **最小修复建议**：一律替换为 `json.loads()` 或 `yaml.safe_load()`；若必须使用 pickle，仅对内部签名过的数据使用，并加上 HMAC 校验。

### IV-04：文件上传未校验类型与内容
- **严重级别**：High
- **触发条件**：diff 中新增文件上传接口，仅依赖 `content_type` 头或文件扩展名判断类型，未校验 magic bytes；上传目录可执行或可被 Web Server 直接访问。
- **攻击路径**：上传伪装成 `.png` 的 `.py`/`.php` 文件 → 访问上传路径 → 服务端脚本执行（RCE）。
- **最小修复建议**：使用 `python-magic` 校验文件头 MIME；重命名文件为随机 UUID；上传目录挂在非 Web Root 且挂载为 `noexec`；对可执行扩展做黑名单+白名单双保险。

---

## 2. 鉴权与越权（AuthN / AuthZ / BOLA）

### AZ-01：接口缺失认证装饰器/中间件
- **严重级别**：Critical
- **触发条件**：diff 中新增路由未添加 `@login_required`、`@jwt_required`、`Depends(get_current_user)` 等认证装饰器/依赖，且框架默认不启用全局认证。
- **攻击路径**：未携带任何 Token 直接请求新增接口 → 匿名访问敏感操作。
- **最小修复建议**：在路由函数/类视图上显式添加认证依赖；推荐在路由层启用默认 `authenticate=True`，对公开接口使用 `@allow_anonymous` 显式豁免。

### AZ-02：水平越权（BOLA / IDOR）—— 对象级权限缺失
- **严重级别**：Critical
- **触发条件**：diff 中接口通过 URL 路径参数或请求体中的资源 ID（`user_id`、`order_id`、`tenant_id`、`account_id`）查询/修改资源，未校验该资源是否归属当前登录用户/租户。
- **攻击路径**：`GET /api/orders/10086` → 仅校验 "是否登录"，未校验 `order.user_id == current_user.id` → 遍历订单 ID 获取他人订单。
- **最小修复建议**：所有通过 ID 访问对象的查询必须追加归属过滤条件：`Order.query.filter_by(id=oid, user_id=current_user.id).first_or_404()`；多租户场景必须在查询层强制注入 `tenant_id` 过滤（可通过 SQLAlchemy Session/MyBatis 拦截器全局注入）。

### AZ-03：垂直越权——角色/权限校验缺失
- **严重级别**：High
- **触发条件**：diff 中新增管理/审批/资金类接口，仅依赖前端菜单隐藏，后端未校验角色（`is_staff`、`role == 'admin'`、`permission in [...]`）。
- **攻击路径**：普通用户直接 POST `/admin/delete_user` → 后端未校验角色 → 执行管理员操作。
- **最小修复建议**：对敏感接口添加显式权限装饰器（如 `@roles_required('admin')`、`@permission_required('user:delete')`）；禁止通过"在 handler 内 if 判断不 return"的隐式鉴权。

### AZ-04：JWT / Session 配置不安全
- **严重级别**：High
- **触发条件**：diff 中出现以下任一：`JWT_ALGORITHM = 'HS256'` 但使用弱密钥/空密钥；`JWT_ALGORITHM = 'none'`；Session Cookie 未设置 `Secure`/`HttpOnly`/`SameSite=Lax|Strict`；Token 永不过期；验证时 `verify_exp=False`、`verify_signature=False`。
- **攻击路径**：算法切换为 `none` → 伪造任意用户 Token；Cookie 无 HttpOnly → XSS 窃取 Session；无 SameSite → CSRF。
- **最小修复建议**：强制 `HS256/RS256` + 强随机密钥（≥256bit）；`ACCESS_TOKEN_EXPIRE_MINUTES ≤ 30`；Cookie 设置 `secure=True, httponly=True, samesite='Lax'`；开启 `verify_exp` 与 `verify_signature`。

---

## 3. 注入（Injection）

### IJ-01：SQL 注入——字符串拼接/格式化
- **严重级别**：Critical
- **触发条件**：diff 中出现 `db.execute(f"SELECT ... WHERE id = {user_input}")`、`db.execute("SELECT ... WHERE name = '%s'" % name)`、`text("... " + param)` 等将用户输入直接拼接进 SQL 语句的写法；或使用 ORM 但对 `order_by`/`having`/表名/列名使用原始字符串拼接（非参数化）。
- **攻击路径**：`?id=1 OR 1=1--` → 拖库；`?id=1; DROP TABLE users--` → 删表。
- **最小修复建议**：全部使用参数化查询（ORM 的 `.filter()` / `.where()` 或 `text("... WHERE id = :id").bindparams(id=...)`）；动态 ORDER BY 列名使用白名单字典映射，禁止直接拼接。

### IJ-02：命令注入（OS Command Injection）
- **严重级别**：Critical
- **触发条件**：diff 中出现 `os.system()`、`os.popen()`、`subprocess.call(cmd, shell=True)`、`subprocess.run(cmd, shell=True)`、`commands.getoutput()` 且 `cmd` 包含用户可控内容；或 `shell=False` 但将用户输入作为 `args[0]` 之外的列表元素拼接进 shell 解释器。
- **攻击路径**：`ping?host=8.8.8.8;cat /etc/passwd` → 执行任意系统命令。
- **最小修复建议**：禁止 `shell=True`；命令和参数以列表形式传入 `subprocess.run([...], shell=False)`；对主机名/IP 等参数做严格正则校验（`^[a-zA-Z0-9.\-:]+$`）；优先使用语言原生库替代 shell 调用。

### IJ-03：服务端模板注入（SSTI）
- **严重级别**：Critical
- **触发条件**：diff 中出现 `Template(user_input).render()`（Jinja2/String.Template/Mako）、`render_template_string(request.args.get('tpl'))`、`jinja2.Environment().from_string(user_controlled)` 等将用户输入作为模板内容的写法。
- **攻击路径**：`?tpl={{config}}{{''.__class__.__mro__[1].__subclasses__()}}` → 读取配置/执行任意 Python 代码。
- **最小修复建议**：永远不要将用户输入作为模板字符串；使用 `render_template('file.html', **context)` 传值；若确需动态模板，使用沙箱环境（`jinja2.sandbox.SandboxedEnvironment`）并对变量做严格白名单。

### IJ-04：XSS——未转义输出与不安全 `Markupsafe` 用法
- **严重级别**：High
- **触发条件**：diff 中在 Jinja2 模板中使用 `|safe`、`{{! variable }}` 关闭自动转义，且内容来自用户输入；返回 JSON 时将用户可控 HTML 直接写入 `innerHTML` 等价的下游消费；使用 `Markup(user_input)` 包裹不可信内容。
- **攻击路径**：用户提交昵称 `<script>fetch('/steal?c='+document.cookie)</script>` → 其他用户访问页面触发脚本。
- **最小修复建议**：移除不必要的 `|safe`/`Markup()`；必须渲染 HTML 的场景使用 `bleach.clean()` 做标签/属性白名单过滤；前端渲染使用框架默认转义（React/Vue 默认机制），禁止 `v-html`/`dangerouslySetInnerHTML` 直接注入用户内容。

### IJ-05：NoSQL / LDAP / XPath / 表达式注入
- **严重级别**：High
- **触发条件**：diff 中出现将用户输入直接传入 Mongo 查询操作符（`{"$where": user_input}`、`{"username": req.json.user}` 但未校验是否嵌套字典注入 `$ne`/`$gt`）、LDAP DN 拼接、XPath 字符串拼接、`eval()`/`exec()`/`ast.literal_eval`（对外部输入）等。
- **攻击路径**：Mongo 中提交 `{"username": {"$ne": null}, "password": {"$ne": null}}` → 绕过登录；`eval(user_input)` → RCE。
- **最小修复建议**：对 Mongo 查询先做类型校验（确认字段值是原始类型而非 dict），禁止 `$where` 拼接；LDAP 使用 `ldap3` 参数化/escape 函数（`ldap3.utils.conv.escape_filter_chars`）；全面禁止 `eval/exec` 处理外部输入。

---

## 4. 敏感信息处理（Sensitive Data Exposure）

### SD-01：日志中输出敏感字段
- **严重级别**：High
- **触发条件**：diff 中 `logging.info/debug/error(...)`、`print(...)` 直接打印 `password`、`token`、`secret`、`access_key`、`id_card`、`phone`、`credit_card`、`authorization` 头、`session` 内容、完整请求 body 或完整 SQL 含参数。
- **攻击路径**：日志系统被未授权访问/ELK 公开 → 直接获取凭据；日志聚合到第三方 SaaS → 数据泄露合规风险。
- **最小修复建议**：配置 logging Filter 对敏感 key 做掩码（`****`）；禁止 `log.debug(f"req body: {request.json}")` 全量打印；使用结构化日志时对敏感字段使用 `SecretStr`（Pydantic）自动屏蔽 `repr`。

### SD-02：硬编码密钥/凭据
- **严重级别**：Critical
- **触发条件**：diff 中出现明文 `SECRET_KEY = "xxx"`、`DB_PASSWORD = "xxx"`、`AWS_ACCESS_KEY_ID = "AKIA..."`、`API_KEY = "sk-..."`、私钥 PEM 内容等硬编码字符串。
- **攻击路径**：代码仓库被 clone/内部泄露 → 直接获取生产密钥 → 全面失陷。
- **最小修复建议**：所有密钥通过环境变量（`os.environ["SECRET_KEY"]`）或密钥管理服务（Vault/KMS/Aliyun KMS）读取；对已泄露密钥立即轮换；启用 pre-commit secret scanning（如 `detect-secrets`、`gitleaks`）。

### SD-03：异常堆栈/调试信息回显
- **严重级别**：Medium
- **触发条件**：diff 中 `DEBUG=True`（Django/Flask）、`PROPAGATE_EXCEPTIONS=True`、`app.config['DEBUG']=True`、生产环境返回 `traceback.format_exc()` 给客户端、使用 `debug=True` 参数启动。
- **攻击路径**：触发异常 → 堆栈回显文件路径、库版本、SQL 语句、内部变量 → 为进一步攻击提供情报。
- **最小修复建议**：生产环境 `DEBUG=False`；配置统一异常处理器，对外仅返回 `{"code":500,"msg":"internal error"}`，详细堆栈写入内部日志；关闭 Werkzeug Debugger PIN 页面。

### SD-04：敏感数据未加密存储或明文传输
- **严重级别**：High
- **触发条件**：diff 中密码字段使用明文存储或可逆加密（非 bcrypt/argon2/scrypt）；身份证/银行卡号明文入库；内部服务调用未启用 TLS 或跳过证书校验（`verify=False`）。
- **攻击路径**：数据库被拖库 → 直接拿到明文密码/证件号；中间人抓包 → 获取传输内容。
- **最小修复建议**：密码使用 `bcrypt`/`argon2-cffi`/`passlib` 哈希；敏感 PII 字段使用 AES-GCM/KMS 信封加密；所有 HTTP 客户端调用强制 `verify=True`（requests）或加载 CA 证书。

### SD-05：响应中泄露敏感字段
- **严重级别**：Medium
- **触发条件**：diff 中序列化/返回模型包含 `password_hash`、`reset_token`、`internal_id`、`is_admin` 等不应暴露给前端的字段；分页/列表接口返回了其他用户的手机号/邮箱等 PII。
- **攻击路径**：正常请求用户列表接口 → 返回所有人手机号/密码 hash。
- **最小修复建议**：使用 `pydantic` Response Model / Marshmallow `only`/`exclude` 显式白名单输出字段；禁止直接 `jsonify(user.__dict__)` 或 `model_to_dict(user)` 无过滤输出。

---

## 5. SSRF（服务端请求伪造）

### SR-01：服务端请求用户可控 URL 未做限制
- **严重级别**：Critical
- **触发条件**：diff 中服务端根据用户输入发起 HTTP 请求——`requests.get(user_url)`、`urllib.request.urlopen(user_url)`、`httpx.get(url)`、`aiohttp.get(url)`、爬虫/缩略图/图片下载/Webhook 回调等场景，URL 完全用户可控且未做协议/主机/IP 校验。
- **攻击路径**：传入 `http://169.254.169.254/latest/meta-data/` → 读取云元数据拿临时凭证；传入 `http://127.0.0.1:6379/` → 探测/攻击内网 Redis/MySQL。
- **最小修复建议**：
  1. 协议白名单：仅允许 `http`/`https`，禁止 `file://`、`gopher://`、`dict://`、`ftp://`；
  2. DNS 解析后校验 IP 不在私有网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`127.0.0.0/8`、`169.254.0.0/16`、`::1`、`fc00::/7`、`fe80::/10`）及云元数据地址（`169.254.169.254`、`100.100.100.200` 等）；
  3. 优先使用业务域名白名单映射；
  4. HTTP 客户端禁止跟随重定向（`allow_redirects=False`）或对重定向地址重复上述校验；
  5. 请求出口走专用网络命名空间/代理，禁止访问内网。

### SR-02：DNS Rebinding 防护缺失
- **严重级别**：High
- **触发条件**：diff 中虽然做了 DNS 解析校验 IP，但校验和实际请求分离（先解析校验，再让 requests 自己解析请求），或未固定解析结果。
- **攻击路径**：攻击者控制域名首次解析返回公网 IP 通过校验，第二次解析返回内网 IP → SSRF 绕过。
- **最小修复建议**：在 URL 校验通过后，将解析到的 IP 固定（通过 `requests` 的 `HTTPAdapter` + 自定义 `poolmanager` 或直接请求 IP + `Host` 头），确保实际请求不重新解析。

---

## 6. 外部调用（Outbound Calls / Integrations）

### OC-01：外部 HTTP 调用未设置超时
- **严重级别**：Medium
- **触发条件**：diff 中 `requests.get/post()`、`httpx.get()`、`aiohttp` 调用未传 `timeout` 参数；SDK 客户端初始化未配置连接/读取超时。
- **攻击路径**：外部服务慢响应/挂起 → 工作线程/连接池耗尽 → 拒绝服务（DoS）。
- **最小修复建议**：所有外部 HTTP 调用必须设置显式超时（建议 `timeout=(connect_timeout=2s, read_timeout=5s)`）；aiohttp 使用 `ClientTimeout(total=...)`。

### OC-02：外部调用重试风暴/无熔断
- **严重级别**：Medium
- **触发条件**：diff 中对外部接口使用无退避的无限重试（`while True: try...except: retry`）、未配置最大重试次数与断路器；重试未做幂等性判断。
- **攻击路径**：下游故障 → 重试风暴放大流量 → 自身线程池/下游双重雪崩。
- **最小修复建议**：使用 `tenacity` 等库配置 `stop_after_attempt(3)` + `wait_exponential` 退避；仅对幂等方法（GET）重试；引入熔断（如 `pybreaker`）。

### OC-03：TLS 证书校验关闭
- **严重级别**：High
- **触发条件**：diff 中出现 `requests.get(..., verify=False)`、`httpx.get(..., verify=False)`、`urllib3.disable_warnings(InsecureRequestWarning)`、`ssl._create_unverified_context()`。
- **攻击路径**：中间人攻击 → 篡改外部 API 响应/窃取 API Key。
- **最小修复建议**：强制 `verify=True`（默认）；自签名证书场景传入 CA Bundle 路径（`verify='/etc/ssl/certs/internal-ca.pem'`）；移除 `InsecureRequestWarning` 屏蔽。

### OC-04：Webhook 回调未校验签名
- **严重级别**：High
- **触发条件**：diff 中新增 Webhook 接收端点，仅依赖来源 IP 或 URL 中的 token 验证，未对请求体做 HMAC 签名校验；或使用常量时间字符串比较（`==`）比对签名。
- **攻击路径**：攻击者伪造回调请求（X-Forwarded-For 伪造来源 IP）→ 触发业务逻辑（支付成功、订单状态变更）。
- **最小修复建议**：使用 HMAC-SHA256 对原始请求体计算签名，通过 `hmac.compare_digest()` 常量时间比对；时间戳+nonce 防重放；签名密钥通过 KMS 下发。

### OC-05：消息队列/缓存消费未做权限与内容校验
- **严重级别**：Medium
- **触发条件**：diff 中消费 Redis/Kafka/RabbitMQ 消息时，默认信任消息内容并直接执行（如 `eval(msg['code'])`、`getattr(obj, msg['method'])()`、反序列化 pickle）；未校验生产者身份。
- **攻击路径**：未授权访问 MQ/Redis → 投递恶意消息 → 触发内部命令执行或数据篡改。
- **最小修复建议**：消费消息视同外部输入做完整 Schema 校验；MQ 启用 ACL/SASL 认证；禁止基于消息内容动态调用方法/执行代码。

---

## 7. 供应链风险（Supply Chain）

### SC-01：依赖新增/升级未固定版本与哈希
- **严重级别**：High
- **触发条件**：diff 中 `requirements.txt`/`pyproject.toml`/`Pipfile` 新增依赖使用模糊版本（`package>=x`、`package~=x`、无版本号）、未 pin 哈希；`pip install` 未使用 `--require-hashes`；直接从非官方 PyPI 源安装。
- **攻击路径**：恶意包同名抢注/typosquatting → 安装后 `setup.py` 中执行恶意代码 → CI/生产环境失陷；依赖被篡改 → 投毒。
- **最小修复建议**：使用 `pip-tools`/`poetry.lock`/`pdm.lock` 固定版本与哈希（`pip-compile --generate-hashes`）；`pip install --require-hashes -r requirements.txt`；配置私有源镜像并校验源 TLS 证书。

### SC-02：引入已知存在高危 CVE 的依赖
- **严重级别**：High
- **触发条件**：diff 新增/升级的依赖版本在 CVE 数据库（NVD/GHSA）中存在 Critical/High CVE 且有可用修复版本；或引入已废弃/不再维护（>1 年无提交、无 issue 响应）的包。
- **攻击路径**：利用已知 CVE（如 `requests` 旧版本代理授权头泄露、`PyYAML<5.4` 反序列化、`Flask<0.12.3` debug RCE、`pillow` 多个内存漏洞）→ 远程攻击。
- **最小修复建议**：CI 中集成 `pip-audit`/`safety check`/`Dependabot` 阻断高危依赖；选择活跃维护的替代包；必须使用受影响版本时在 SPEC 中注明补偿控制。

### SC-03：安装脚本/`setup.py` 执行任意代码
- **严重级别**：Critical
- **触发条件**：diff 中新增的内部包 `setup.py`/`setup.cfg` 在 install 阶段执行网络请求、写文件、执行 shell；或引入的第三方包在 `__init__.py` 顶层有副作用（网络请求、写系统文件）。
- **攻击路径**：`pip install` 时自动执行 setup.py → 安装阶段即执行恶意代码 → 开发机/CI 环境 RCE。
- **最小修复建议**：内部包 `setup.py` 仅做包声明，禁止安装期副作用；对第三方新引入包做代码审查（或使用 `pip install --no-deps` 分步验证）；CI 使用隔离虚拟机构建。

### SC-04：CI/CD 与构建脚本权限过大
- **严重级别**：High
- **触发条件**：diff 中修改 GitHub Actions/GitLab CI/Jenkinsfile，使用 `pull_request_target` 触发且 checkout PR 代码、使用持久化的 long-lived token（`secrets.PERSONAL_ACCESS_TOKEN`）、构建产物未签名即推送生产镜像、未对镜像做漏洞扫描。
- **攻击路径**：外部贡献者提交 PR → CI 在特权环境执行 PR 代码 → 窃取 secrets → 污染生产镜像。
- **最小修复建议**：PR 触发使用 `pull_request`（无 secrets）而非 `pull_request_target`；部署使用 OIDC 短期凭证替代静态 Token；镜像构建后经 Trivy/Grype 扫描高危漏洞再推送；镜像签名（cosign）后部署。

### SC-05：运行时动态加载/`pip install` 外部代码
- **严重级别**：Critical
- **触发条件**：diff 中代码运行时执行 `pip install`、`__import__(user_input)`、`importlib.import_module(user_input)`、`sys.path.insert` 指向用户可控目录、从远程 URL `exec(download)` 加载代码插件。
- **攻击路径**：运行时加载攻击者控制的模块 → 立即 RCE。
- **最小修复建议**：禁止运行时安装依赖；动态加载必须走内置插件注册表（白名单模块名）；插件包必须经过签名与完整性校验。

### SC-06：打包产物中包含敏感文件
- **严重级别**：Medium
- **触发条件**：diff 中 `MANIFEST.in`/`Dockerfile`/`pyproject.toml` 将 `.env`、`*.pem`、`id_rsa`、`settings_local.py`、`.aws/credentials` 等文件打包进 wheel/Docker 镜像；Docker 镜像 layer 中残留 `pip install` 的 build secret（`--build-arg` 传密钥）。
- **攻击路径**：反向拉取 Docker 镜像/wheel → 解包获取密钥。
- **最小修复建议**：`.dockerignore`/`MANIFEST.in` 排除敏感文件；Docker 多阶段构建，构建密钥用 BuildKit `--mount=type=secret` 而非 build-arg；镜像分发前用 `trivy fs`/`dive` 扫描敏感文件。

---

## 附录 A：发现输出模板（PR 评论必填字段）

评审人对每一处问题必须使用以下结构化格式提交 PR 评论，否则视为无效评审：

```
### [严重级别] 简短标题
- **文件**：`path/to/file.py`
- **行号**：Lxx（指向 diff 中具体行）
- **规则编号**：IJ-01（对应本 SPEC 条目）
- **攻击路径**：用 1–2 句话描述从输入到危害的完整调用链，必须包含具体的参数名/函数名。
- **最小修复建议**：给出可直接替换的最小代码片段或明确的函数/配置变更，不引入额外重构。
```

## 附录 B：评审 Checklist（Diff 必过项）

- [ ] 所有新增路由都有认证装饰器或全局认证默认开启
- [ ] 所有按 ID 访问对象的查询都带归属过滤（`user_id`/`tenant_id`）
- [ ] 所有 SQL 使用参数化，无 f-string/`%`/`+` 拼接
- [ ] 所有 `subprocess` 调用 `shell=False` 且参数为列表
- [ ] 所有外部 HTTP 调用有 `timeout` 且 `verify=True`
- [ ] 所有用户可控 URL 做 SSRF 协议+IP 校验
- [ ] 无 `eval/exec/pickle.loads/yaml.load(无SafeLoader)` 处理外部输入
- [ ] 无硬编码密钥；日志已配置敏感字段掩码
- [ ] 生产 `DEBUG=False`，统一异常处理不回显堆栈
- [ ] `requirements.txt`/`lock` 文件变更已过 `pip-audit`/`safety`
- [ ] 密码使用 bcrypt/argon2；敏感 PII 已加密
- [ ] Webhook 接口使用 HMAC 签名 + 常量时间比较
