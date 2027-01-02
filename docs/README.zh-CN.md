# REAegis

**在发布前排查意外打包的源码和敏感信息。**

REAegis 提供认证加密代码保护、服务端逻辑隔离与发布验证。发布流程采用“审计 → 明确选择移除项 → 生成独立副本 → 验证”的流程，帮助减少向 REA 等逆向工具直接暴露的源码、配置和调试信息。项目与 REA 维护者没有隶属关系。

可以用 [内置演示](#试跑内置演示) 复现一个常见问题：压缩后的 JavaScript 配套的 source map 仍包含原始源码。演示会审计样例、生成移除 source map 的独立副本，再用回执摘要验证副本，并比较两次运行的输出。

已发布版本见 [Releases](https://github.com/ShuaixinHuang/rea-aegis/releases)，待发布修复见 [更新日志](../CHANGELOG.md)，主分支测试结果见 [CI](https://github.com/ShuaixinHuang/rea-aegis/actions/workflows/ci.yml?query=branch%3Amain)。如果可以用公开或合成样例复现异常，请 [提交审计反馈](https://github.com/ShuaixinHuang/rea-aegis/issues/new?template=audit-report.yml)。涉及漏洞或敏感信息时，请参照 [安全策略](../SECURITY.md)。

## 安装与使用

需要 Python 3.11+，运行时没有第三方依赖。首版通过 GitHub 发布，尚未发布到 PyPI。

```bash
python -m pip install "git+https://github.com/ShuaixinHuang/rea-aegis.git@v0.1.1"
rea-aegis audit ./dist
rea-aegis audit ./app.asar --format json
rea-aegis audit ./app.zip --format sarif > report.sarif
rea-aegis harden ./dist ./protected --remove-source-maps --omit .env
rea-aegis verify ./protected --receipt-sha256 从可信外部位置记录的摘要
```

加固仅支持目录副本，输出目录必须不存在且与输入互不包含。不会改写输入，也不会自动删除源码文件、执行应用或访问网络。

在开发分支中，运行 `rea-aegis harden dist protected --remove-source-maps --omit .env --dry-run` 可预览副本将排除的文件。JSON 中的 `dry_run` 为 `true`，`kept_files`、`removed_files` 和 `removed_bytes` 分别表示保留文件数、排除文件数和排除文件的总字节数。`removed` 按相对路径列出每项的 `path`、`bytes` 和 `reason`。例如，`.env` 标记为 `explicit-omit`，识别出的 `main.js.map` 标记为 `source-map`。显式排除优先，同一文件只统计一次。

预览仍会读取输入文件并检查映射与回执大小。请在已有目录下指定尚未使用的输出路径。预览不会创建副本或回执，也不会验证输出、测试写入权限或预留路径。报告包含文件名，不含文件内容和摘要。核对后去掉 `--dry-run` 重新运行，命令会按当时的文件生成副本并给出回执摘要。

预览和复制都会检查输入根目录的回执保留路径 `.rea-aegis.json`，即使指定了 `--omit` 也一样。在[不区分大小写的目录](https://learn.microsoft.com/zh-cn/windows/wsl/case-sensitivity)中，名为 `.REA-AEGIS.JSON` 的文件或目录也会占用该路径。遇到此错误时，请改用原始发布目录。子目录中的 `assets/.rea-aegis.json` 可以保留。预览按输入目录的规则检查，输出所在的文件系统可能另有命名限制。

开发分支的 `harden` 和 `verify` 也支持 `--max-entries`，默认上限为 10,000。假设 `dist/assets/` 下有 10,000 个脚本，`dist` 根目录下还有一份待移除的源码映射。计入 `assets` 目录和映射文件，输入共 10,002 项。可运行 `rea-aegis harden dist protected --remove-source-maps --max-entries 10002 --dry-run` 预览，核对后去掉 `--dry-run` 创建副本。

移除映射后，运行 `rea-aegis verify protected --receipt-sha256 YOUR_RECORDED_SHA256 --max-entries 10001` 并填入之前记录的回执摘要。根目录和自动生成的回执不计入上限。每次运行单独指定限额，调高上限可能增加内存和耗时，回执仍不能超过 4 MiB。

超出条目上限时，命令返回 2。标准错误流中的 JSON 用 `entry_limit.directory` 标出停止枚举的目录，用 `entry_limit.minimum_entries` 给出已知的条目数下限。遇到首个超额条目就会停止，实际总数可能更大。

在 Windows 上，`dist/assets` 这样的[目录联接点](https://learn.microsoft.com/en-us/windows/win32/fileio/hard-links-and-junctions)可能指向发布目录外的共享文件。开发分支的 `rea-aegis audit dist` 将联接点记为一个 `unexamined` 条目，跳过其内容并继续检查其他文件，最终报告部分覆盖并返回 2。`harden` 和 `verify` 会拒绝联接点，即使目标文件与回执一致。三条命令都拒绝以联接点作为输入根目录。

请把需要发布的文件放进普通目录后重试。检查范围包括所选根目录和遍历到的子项，不逐级检查输入路径的上级目录。运行期间请保持目录结构和内容稳定。

`--omit` 需要指定相对于输入目录的现有文件路径，不支持通配符。在 Windows 上，`--omit config\local.txt` 和 `--omit config/local.txt` 指向同一文件，回执统一使用 `/`。移除 source map 同样需要显式选择，无法解释或超过读取限制的 `.map` 会拒绝自动删除。

开发分支会提示独立 `.map` 文件中的 JSON 语法错误位置，例如 `Invalid JSON at line 4, column 8.`。行号和字符列号从 1 开始，提示不包含源码。`audit` 将位置写入 `unexamined` 条目的 `json_location`，SARIF 中对应 `properties.jsonLocation`。如果文件只读了一部分，或 JSON 语法正确但映射结构不受支持，则不标注语法错误位置。

SARIF 查看器可通过 `physicalLocation.region` 定位语法错误，列号按 Unicode 码点计算。如果解析器在换行后立即遇到文件末尾，`json_location` 指向下一行第 1 列。此时审计 JSON 还会提供 `json_eof_position`，对应 SARIF 在最后一个物理行的换行符之后标注的位置。

运行 `harden --remove-source-maps` 或加上 `--dry-run` 时，可在标准错误流的 JSON 中查看相对路径 `path`、行号 `json_location.line` 和列号 `json_location.column`。

在开发分支中，`harden --remove-source-maps` 对单个映射文件的默认解析上限为 2 MiB。[webpack 生成的映射](https://webpack.js.org/configuration/devtool/)包含原始源码时可能超过这个上限。预览和复制都会在计算文件摘要前，先按目录清单检查待识别的映射文件。用 `--omit` 明确排除的文件不参与这项检查。

如果发现超限文件，命令返回 2。标准错误流中的 JSON 给出首个超限文件的相对路径 `path`、字节数 `map_bytes` 和当前上限 `max_map_bytes`。`oversized_maps.count` 是超限文件总数，`oversized_maps.largest` 给出最大文件的路径和字节数，`oversized_maps.examples` 按路径顺序列出最多 10 项。检查通过后，程序还会按计算摘要时读到的实际大小再次检查。

例如，运行 `rea-aegis harden dist protected --remove-source-maps --max-map-bytes 4194304` 可把单个映射的上限调到 4 MiB。解析 JSON 需要的内存可能超过文件大小，请根据构建机器的可用内存选择上限。此选项必须与 `--remove-source-maps` 一起使用，不改变 `audit` 的限制。成功运行时仍会完整读取每个输入文件来计算摘要。

假设 `dist` 中有 `.env` 和 `config/local.json` 两个文件。在开发分支运行 `rea-aegis harden dist protected --omit .env --omit config --omit debug.pdb` 时，命令会在创建副本前以退出码 2 停止。标准错误流中的 JSON 会把 `config` 列在 `invalid_omissions.directories` 下，把 `debug.pdb` 列在 `invalid_omissions.missing` 下。两个列表分别去重并排序。要排除现有的两个文件，请使用 `--omit .env --omit config/local.json`。

保留的文件字节不变，空目录会保留。回执记录文件清单与 SHA-256，但不是数字签名；如果攻击者能替换产物和回执，就能同时重新计算二者，因此需要把回执摘要保存在可信外部位置。验证结果不等于应用运行行为证明。所有者、ACL、扩展属性、硬链接关系、时间戳及特殊权限位不保留，目录使用新建权限；发布前仍需运行自己的应用与安装测试。

在开发分支中，若副本与回执不符，`verify` 返回退出码 2，并在标准错误流输出 JSON。例如，打包时重命名了资源目录又丢失了空目录，可以在同一次报错中查看 `inventory.files` 和 `inventory.directories`。每组缺失项（`missing`）或新增项（`unexpected`）都给出总数 `count` 和按相对路径排序的前 10 项 `paths`。没有差异的组会省略。

清单一致后才会检查文件内容。`path` 标明首个不匹配文件的相对路径，`mismatched_fields` 列出不一致的字段。等长改写会改变 `sha256`，将 LF 转为 CRLF 还会改变 `bytes`。在 POSIX 上，文件失去执行权限时可能只有 `executable` 不匹配。错误不会输出文件内容或摘要值。外部提供的回执摘要不匹配时，验证会在比较清单前停止。

若打包时可能改写了多个文件，可运行 `rea-aegis verify ./protected --receipt-sha256 YOUR_RECORDED_SHA256 --summarize-mismatches`。清单一致后，即使发现差异也会继续读取其余文件。错误中的 `file_mismatches.count` 统计有差异的文件数，每个文件只计一次。`field_counts` 按字段计数，同一文件可以计入多项。`examples` 按相对路径排序，列出前 10 个有差异文件的 `path` 和 `mismatched_fields`。若读取失败或结束时发现清单变化，命令会报告该错误，并省略不完整的统计。

## 试跑内置演示

先按上面的命令安装 v0.1.1。以下命令使用同版本的样例，输出目录 `../demo-protected` 需要尚未创建。

```bash
git clone --depth 1 --branch v0.1.1 https://github.com/ShuaixinHuang/rea-aegis.git
cd rea-aegis
rea-aegis audit examples/demo --format json   # 退出码 1，发现嵌入源码
rea-aegis harden examples/demo ../demo-protected --remove-source-maps
# 用上一步输出的 receipt_sha256 替换下方的占位符
rea-aegis verify ../demo-protected --receipt-sha256 YOUR_RECORDED_SHA256
rea-aegis audit ../demo-protected --format json   # 默认阈值下退出码 0
```

如果已安装 Node.js，可以分别运行 `node examples/demo/main.js` 和 `node ../demo-protected/main.js`。两次均应输出 `{"total":13.5}`。

## 能力与边界

- 审计目录、单个文件、经典单磁盘 ZIP、Electron ASAR。
- 发现 v3 source map、嵌入源码、映射引用、私钥标记、凭据候选、环境配置、源码附件与调试旁文件。
- 重复 ZIP 文件名保留不同序号身份，不用后一个覆盖前一个。
- 预算不足、无法读取、加密、外部 ASAR 成员、链接、嵌套归档等保持“部分覆盖”，不会静默算通过。
- 只输出敏感命中的规则与字节位置，不输出匹配值；文件名和选定路径仍会出现在报告中。
- v0.1.1 不支持 ZIP64。开发分支仅对下文的 Windows 应用包及其捆绑包支持特定的单卷 ZIP64 布局。仍不支持多卷 ZIP、ZIP/ASAR 改写或递归解包。原生二进制只做有限字节标记检查，不解码其语义。

默认限制：10,000 项、每成员 2 MiB、累计内容 64 MiB、ZIP 载体 32 MiB、归档头 4 MiB。内容预算可用 `--max-file-bytes` 和 `--max-total-bytes` 明确提高。

退出码：`0` 为配置检查完成且未达到失败阈值，`1` 为达到阈值，`2` 为部分覆盖或错误。默认失败阈值为 `high`；不应把退出 `0` 理解为完全安全。

开发分支的命令行报告会记录本次生效的阈值和退出码。文本和 JSON 使用 `fail_on` 和 `exit_code`，SARIF 在 `runs[0].invocations[0]` 下使用 `properties.failOn` 和 `exitCode`。完整扫描达到阈值时，`executionSuccessful` 仍为 `true`，退出码为 1。扫描不完整时，即使已发现高风险项，退出码仍为 2。

例如，使用 `--fail-on critical` 时，`high` 和 `critical` 在 SARIF 中都显示为 `error`。`runs[0].results` 中每条结果的 `properties.severity` 会保留原始级别。筛选 `properties.meetsThreshold` 为 `true` 的结果，在这个例子中就只会得到 `critical` 项。判断扫描是否完整仍需查看退出码。

在开发分支中，运行 `rea-aegis audit examples/demo/main.js.map --max-file-bytes 64`，`unexamined` 提示会指出触发了单文件读取上限。把参数换成 `--max-total-bytes 64` 后，同样只读取 64 字节，提示会指出触发了总读取上限。两项同时达到时会列出两项，三种情况的退出码均为 2。

文件未读完时，JSON 会在对应条目中记录该文件的 `examined_bytes` 和 `declared_bytes`。若触发读取上限，`limited_by` 会列出 `limits` 中对应的 `file_bytes`、`total_bytes` 或两者。SARIF 在每条结果的 `properties` 中使用 `examinedBytes`、`declaredBytes` 和 `limitedBy`。调整这些上限无法读取 ZIP 加密条目或 ASAR 包外文件。

开发分支的 `--max-entries` 对整个目录树生效，文件和子目录都计入条目数，根目录除外。例如，`app` 下有 `main.js` 和一个含 4 个文件的 `static` 子目录。运行 `rea-aegis audit app --max-entries 3 --format json` 会在列出 `static` 的内容时停止，返回 2。此时 `entry_limit.directory` 为 `static`，`entry_limit.minimum_entries` 为 4。若停在根目录，路径为 `.`。

文件系统读取器发现第一个超限条目就会停止。同样的目录打成 [ASAR](https://github.com/electron/asar) 后，包头已列出 4 个子文件，已知下限可达 6。未遍历的目录里还可能有更多文件。调整上限时可将下限与 `limits.files` 对照，`members` 只统计已处理的条目。SARIF 在 `runs[0].invocations[0].properties.entryLimit` 中记录 `directory` 和 `minimumEntries`。

在开发分支中，如果 ZIP 里有 `a.txt` 和 `b.txt` 两个条目，中央目录占 102 字节，运行 `rea-aegis audit release.zip --max-entries 1 --max-header-bytes 101` 会同时指出这两项超限。此时尚未检查任何成员，退出码为 2。可将 JSON 的 `exceeded_limits` 与配置值 `limits` 对照。这个例子中，前者为 `{"files": 2, "header_bytes": 102}`。SARIF 在 `runs[0].invocations[0].properties.exceededLimits` 中记录相同的值。

报告只列出导致当前检查停止的超限项。ZIP 文件本身过大时，`archive_bytes` 给出文件大小，此时尚未读取中央目录。复制的 Python 应用包通过中央目录检查后，还会核对解释器行与目录的合计大小。ASAR 的 `header_bytes` 取自包头声明的 JSON 长度。归档声明值尚未核实，请根据可用资源决定是否提高上限。

开发分支在所有平台上都把 ZIP 成员名中的反斜杠视为目录分隔符。例如，[旧版 .NET Framework 生成的 ZIP](https://learn.microsoft.com/en-us/dotnet/framework/migration-guide/mitigation-ziparchiveentry-fullname-path-separator) 中的 `config\.env.production` 在 Linux 上也会触发 `environment-file`。如果下一项是 `config/.env.production`，报告会用 `zip[0]/config/.env.production` 和 `zip[1]/config/.env.production` 区分两项，审计仍会分别读取原始成员。即使打包者本想将反斜杠作为普通字符，ZIP 审计也沿用这一约定。直接扫描文件系统时的路径处理保持不变。

在开发分支中，如果 Python 因不支持某种压缩方法或缺少解压模块而无法打开 ZIP 成员，审计会将该项标为 `unexamined`，继续检查后续成员。该项仍计入成员总数和声明字节数，文件名也参与检查，未读内容不占用读取预算。覆盖状态仍为部分覆盖，退出码为 2。

例如，Python 3.12 可以在报告 `zip[0]/config/.env.production` 的压缩方法为 93 后，继续发现采用 Deflate 压缩的 `zip[1]/bundle.js.map` 中的嵌入源码。要检查前一项的 [Zstandard 压缩内容](https://docs.python.org/3.14/library/zipfile.html#zipfile.ZIP_ZSTANDARD)，请使用包含可选模块 [`compression.zstd`](https://docs.python.org/3.14/library/compression.zstd.html) 的 Python 3.14 或更高版本。

文本错误、JSON 的 `errors` 和 SARIF 的调用通知会标出出错成员的序号，从 0 开始，可区分同名条目。

如果读取时 CRC 校验失败，审计会将该成员标为 `unexamined`，继续检查后续成员。由于读取失败前可能已用掉这次的额度，审计会从总预算扣除本次请求的字节数，在该条目的 `reserved_bytes`（SARIF 中为 `reservedBytes`）中记录，不计入已检查字节数。例如设置 `--max-total-bytes 421`，首次请求读取 416 字节后失败，后续成员合计最多还能检查 5 字节。覆盖状态为部分覆盖，退出码为 2。

提前遇到文件末尾或可识别的成员解码错误也按此处理。归档读写错误、无法与其区分的 BZIP2 错误以及损坏的本地文件头仍可能使扫描停止。受预算限制的读取可能在校验 CRC 前结束。

可参考 [CI 审计示例](../README.md#use-the-audit-as-a-ci-gate)，在保留 JSON 报告的同时把退出码传给 CI。

在开发分支中，审计器会根据 ASAR 包外文件和 ZIP 加密条目的名称提示环境配置、源码、调试文件和嵌套归档。例如，`config/.env.production` 会同时标为高严重度的 `environment-file` 和 `unexamined`。这类提示没有字节偏移量，无法确认文件内容或包外文件是否随应用发布，请核对实际交付的文件。覆盖状态仍为部分覆盖，退出码为 2。

在开发分支中，用 `rea-aegis audit dist/main.js --format json` 可以检查 [webpack 的 `eval-source-map`](https://webpack.js.org/configuration/devtool/) 生成的内联映射。报告中的 `source-map` 表示发现映射，`embedded-source` 表示映射中含有非空源码。审计不会运行打包后的代码。要移除内联映射，请调整构建配置后重新打包。`harden --remove-source-maps` 只移除独立的映射文件。

即使打包工具去掉了末尾的 `=` 或 `==`，`data:application/json;base64,...` 内联映射仍可能包含源码。审计按 [Fetch 数据 URL](https://fetch.spec.whatwg.org/#data-urls) 使用的 [Base64 解码规则](https://infra.spec.whatwg.org/#forgiving-base64-decode)处理内容，允许完全省略填充符，也会忽略 `%0A` 等经过百分号编码的 ASCII 空白字符。填充错误或字符非法时仍报告部分覆盖并返回 2。

每个文件或归档成员最多产生一条 `embedded-source` 提示。例如，同一文件的两份内联映射中，[`sourcesContent`](https://tc39.es/ecma426/#sec-source-map-format) 分别为 `[null, "a"]` 和 `["b", "a", ""]`，则 JSON 中的 `embedded_source_count` 为 3。每个非空字符串计一次，重复内容也计入。`byte_offset` 指向首个包含源码的映射指令，`source_pointer` 给出该映射内的首个位置 `/sourcesContent/1`。

独立的 `.map` 文件同样报告数量和位置，省略指令偏移量。计数包括索引映射中内嵌的各个分段。覆盖不完整时，只统计实际观察到的条目。文本报告显示数量和首个位置，SARIF 对应字段为 `properties.embeddedSourceCount` 和 `properties.sourcePointer`。

使用 webpack 的 [`inline-source-map`](https://webpack.js.org/configuration/devtool/) 时，压缩时删除的注释仍可能保留在映射的 `sourcesContent` 中。开发分支会逐份检查其中的源码。即使私钥头标记只存在于编码后的源码里，`rea-aegis audit dist/main.js --fail-on critical` 在完整扫描后也会返回 1。

在 [Windows PowerShell 5.1](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding?view=powershell-5.1) 中，`Out-File` 默认写入 UTF-16LE 文本。开发分支的 `rea-aegis audit dist/export.txt --format json` 可以检查带字节序标记（BOM）的 UTF-16 大端和小端文本中的私钥头标记和凭据候选。`byte_offset` 从文件或归档成员开头按字节计算，包含 BOM。审计器不会猜测无 BOM 的文本是否为 UTF-16。

例如，用 `Get-Content -Raw -Encoding UTF8 dist/main.js | Out-File export.js` 导出打包文件后，也要对副本运行 `rea-aegis audit export.js`。审计器会检查带 BOM 的 UTF-16 文本中的 `sourceMappingURL` 指令。内联映射可能仍含有原始源码。对于外部映射，只报告引用，不读取目标。

私钥标记和凭据候选两条规则在每个文件或归档成员中各最多报告一次。报告优先给出原始字节直接命中的位置，其次是 UTF-16 文本中的位置。仅在内联映射中命中时，偏移量指向该映射的 `# sourceMappingURL` 或 `@ sourceMappingURL` 起点。

两条发现的字节偏移量相同，也可能来自不同的源码。解码该位置的内联映射后，按 JSON 的 `source_pointer`、SARIF 的 `properties.sourcePointer` 或文本消息中的路径查找每条规则按文档顺序首次命中的源码。例如，`/sourcesContent/2` 指向第 3 项，可在同一映射的 `sources[2]` 查看对应的源文件名。报告不会输出映射中的源文件名或匹配值。审计不会验证凭据是否有效，也不会递归解析嵌入源码中的映射。

在开发分支中，`rea-aegis audit dist/main.js.map --format json` 还会逐项检查独立映射文件中解码后的 [`sourcesContent`](https://tc39.es/ecma426/#sec-source-map-format)。例如，行首的凭据候选在 JSON 中可能紧跟转义字符 `\n`，解码后才能识别换行处的单词边界。

对于独立映射，仅在解码后的源码中命中时，JSON 报告的 `source_pointer` 和 SARIF 结果的 `properties.sourcePointer` 会给出 [JSON Pointer](https://www.rfc-editor.org/rfc/rfc6901.html)，文本报告也会显示该位置。例如，`/sections/1/map/sourcesContent/0` 指向第 2 个分段映射中 `sourcesContent` 数组的第 1 项。这类发现不提供字节偏移量。审计器不会下载缺失的源码或外部映射分段。

如果将 HTTP 响应正文保存为 `site.js.map`，首行可能以 `)]}'` 开头。[映射规范](https://tc39.es/ecma426/#sec-FetchSourceMap)允许 HTTP(S) 响应带上这行前缀。在开发分支中，`rea-aegis audit site.js.map` 会在解析映射时跳过该行，字节偏移量与读取限额仍计入前缀。内联数据 URL 和 `harden --remove-source-maps` 仍要求映射内容能直接解析为 JSON。

在开发分支中，`rea-aegis audit app.asar` 会将[包外文件](https://www.electronjs.org/docs/latest/tutorial/asar-archives#adding-unpacked-files-to-asar-archives)在包头中声明的大小计入总字节数。例如，包内 16 字节已全部读取，另有 1,024 字节存放在包外，报告会显示 `examined_bytes=16/1040`。审计不会打开包外文件，覆盖状态为部分覆盖，退出码为 2。要检查实际发布的包外文件，请单独审计 `app.asar.unpacked` 目录。

在开发分支中，运行 `rea-aegis audit Demo.msix --format json` 或传入 `.appx` 文件，可逐项检查 Windows 应用包。例如，`zip[2]/Assets/app.js.map` 上的 `embedded-source` 表示包中第 3 项包含原始源码。实测 Windows SDK 10.0.26100.0 的 [MakeAppx](https://learn.microsoft.com/en-us/windows/msix/package/create-app-package-with-makeappx-tool) 也会给小包写入 ZIP64 记录。此处支持经典 ZIP 及实测的固定长度单卷 ZIP64 尾部，仍使用 ZIP 原有的读取限制，默认包大小上限为 32 MiB。

审计 [Windows 捆绑包](https://learn.microsoft.com/en-us/windows/msix/package/app-package-formats)（`.msixbundle`、`.appxbundle`）时只读取外层条目。包内的应用包会触发 `nested-archive` 和部分覆盖，退出码为 2。请分别审计各应用包，包括清单引用的外部包。工具不会跟随清单引用、安装应用或验证包签名。

在开发分支中，运行 `rea-aegis audit portal.war --format json` 可逐项检查 [Java Web 应用归档](https://docs.oracle.com/javaee/7/tutorial/packaging003.htm)。例如，压缩后的 `assets/main.js.map` 仍可能包含原始源码。完整扫描发现 `embedded-source` 时，默认阈值下退出码为 1。

运行 `rea-aegis audit suite.ear` 可检查[企业应用归档](https://docs.oracle.com/javaee/7/tutorial/packaging001.htm)的外层条目。EAR 中的 WAR、WAR 的 `WEB-INF/lib` 下的 JAR，以及发布目录中的 WAR 或 EAR 都会触发 `nested-archive`，覆盖不完整，退出码为 2。请单独审计各个模块。独立的 WAR 和 EAR 沿用经典 ZIP 的读取限制，默认归档大小上限为 32 MiB。审计不会解压到磁盘、部署应用或检查服务器配置。

在开发分支中，运行 `rea-aegis audit widget.aar --format json` 可以按 ZIP 的读取限制检查 [Android 库归档](https://developer.android.com/studio/projects/android-library#aar-contents)。例如，一次扫描可以同时发现 `assets/main.js.map` 中的嵌入源码和未展开的 `classes.jar`。嵌套归档会导致部分覆盖，退出码为 2。请单独审计对应的 JAR。若在发布目录中发现 AAR，也需单独审计该文件。审计不会验证 Android 清单或解析字节码。

若同时发布源码包，可运行 `rea-aegis audit widget-sources.jar --fail-on low` 核对其中的 Java 和 Kotlin 源码。所有输入中的 `.java` 和 `.kt` 文件都会按文件名触发低等级的 `source-attachment`，请结合发布计划判断是否需要保留。

在开发分支中，除了检查主包 `.nupkg`，还可以运行 `rea-aegis audit Example.1.0.0.snupkg --fail-on medium` 检查 [NuGet 符号包](https://learn.microsoft.com/en-us/nuget/create-packages/symbol-packages-snupkg)。其中的 `.pdb` 会触发中等级别的 `debug-sidecar`，默认的高等级阈值允许该发现通过。请核对调试符号是否属于预期发布内容。

[旧版符号包](https://learn.microsoft.com/en-us/nuget/create-packages/symbol-packages)还可能附带源码。新增的 `.cs`、`.fs` 和 `.vb` 文件名规则也适用于普通目录。若要让低等级的 `source-attachment` 影响退出码，请使用 `--fail-on low`。独立的 `.snupkg` 沿用 `.nupkg` 的 ZIP 检查和读取限制。嵌套包会导致部分覆盖（退出码 2），请单独审计。审计不会解析 PDB 内部结构或验证包能否发布。

在开发分支中，运行 `rea-aegis audit extension.xpi --format json` 可逐项检查 [Firefox 扩展包](https://extensionworkshop.com/documentation/publish/package-your-extension/)。同一个包使用 `.zip` 或 `.xpi` 后缀时，检查规则和读取限额相同。例如，`zip[2]/main.js.map` 上的 `embedded-source` 表示第 3 个条目包含原始源码。目录、ZIP 或 ASAR 中的扩展包会触发 `nested-archive` 和部分覆盖（退出码 2），请单独审计扩展包。审计不会安装扩展或验证其签名。

在开发分支中，使用 `rea-aegis audit app.pyz --format json` 可逐项检查 [Python zipapp](https://docs.python.org/3/library/zipapp.html) 打包的文件。独立的 `.pyz` 和 `.pyzw` 文件沿用经典 ZIP 的格式检查和读取限额。审计不会运行应用或将文件解压到磁盘。在目录、ZIP 或 ASAR 中遇到这类文件时，外层审计会报告 `nested-archive` 和部分覆盖，退出码为 2。请单独审计应用包以检查其内容。

例如，`python -m zipapp app.pyz -o copy.pyz -p "/usr/bin/env python3"` 可以给现有应用包的副本加上解释器行。如果 ZIP 中央目录的实际起点晚于记录的位置，审计器会核对修正偏移量后的首个本地文件头是否紧接在一行解释器声明之后。该行与中央目录合计不能超过 `--max-header-bytes`。

复制应用包时，缩短或移除解释器行可能使中央目录起点早于记录的位置。审计器会保留可读文件中的发现，并报告中央目录提前了多少字节。由于 Python 可能无法启动该副本，审计仍会报告部分覆盖并返回 2。可从源码目录用所需的 `-p` 参数重新打包，让记录的偏移量与实际位置一致。如果修正后的偏移量越界或剩余前缀无效，审计器会在列出成员前停止。

在 [Caddy 的 `file_server` 中启用 `precompressed`](https://caddyserver.com/docs/caddyfile/directives/file_server) 后，客户端请求 `bundle.js` 时可能收到 `bundle.js.br` 或 `bundle.js.zst`。即使重新构建的脚本已移除内联源码映射，旧压缩副本中也可能仍有源码。开发分支中的 `rea-aegis audit dist` 会按文件名标记 `.br`、`.zst` 和 `.gz` 文件，报告 `nested-archive` 和部分覆盖，退出码为 2。审计这些副本时只统计限额内读取的压缩数据。工具不会解压或比对副本，请分别解压实际发布的各个版本并审计其内容。

开发分支按文件名识别 [npm pack](https://docs.npmjs.com/cli/v10/commands/npm-pack/) 生成的 `.tgz` 包以及[其他常见压缩 tar 后缀](../README.md#auditing-npm-packages)。直接审计这些文件或在目录、ZIP、ASAR 中遇到它们时，工具只在预算内读取容器字节，不解包，报告 `nested-archive`、部分覆盖和退出码 2。需要逐个检查文件时，可审计打包前的暂存目录，结果仅适用于该目录。

完整用法、演示与支持矩阵见 [英文 README](../README.md)，实际验证范围见 [验证记录](verification.md)。

## 三条代码保护链路

- **JS/TS 与 Electron 主进程**：现有构建生成 CommonJS，使用外置密钥进行 AES-256-GCM 加密，认证后加载 `.cjs`，保留模块导出。
- **Linux 原生程序**：加密 ELF，由外置密钥认证解密后从匿名内存文件启动，并转发程序参数。
- **服务端关键逻辑**：私有处理函数与根密钥保留在服务端，客户端通过短时能力令牌调用；网关拒绝重放，并按调用者限速。

```bash
rea-aegis keygen ../operator/master.key
mkdir protected
rea-aegis protect-js ./dist/core.cjs ./protected/core.cjs --key-file ../operator/master.key
REA_AEGIS_KEY_FILE=../operator/master.key node ./protected/core.cjs
rea-aegis protect-native ./dist/app ./protected/app.aegis --key-file ../operator/master.key
rea-aegis run-native ./protected/app.aegis --key-file ../operator/master.key -- argument
```

加密链路使用 Node.js 20+ 内置密码学；Linux 内存加载使用 `memfd`。服务端网关使用 Python 标准库。完整密钥交付、Electron 接入、原生运行上下文和网关部署说明见 [保护部署指南](protection.md)。

开发分支的 `gateway-serve` 在执行处理模块前将其注册到 `sys.modules`，服务结束时清理该注册。处理模块可以同时使用 `from __future__ import annotations` 和 `@dataclass`，也可以在请求处理中用 `typing.get_type_hints()` 解析模块内定义的类型。每次加载的模块名可能不同。如果 `--handler` 选定的函数不存在或不可调用，命令会在标准错误流输出包含该名称的 JSON，退出码为 2。

修改处理文件后请重启网关。例如把 `qty * 10` 改为 `qty * 12`，文件大小和[缓存中的时间戳](https://docs.python.org/3/library/py_compile.html#py_compile.PycInvalidationMode.TIMESTAMP)可能都不变。开发分支的网关每次启动时直接编译 `--handler` 指定的 `.py` 文件，不读写该文件的字节码缓存。处理文件导入的其他模块仍遵循 Python 的常规导入规则。

网关同步调用 `evaluate(request)`，并将返回值序列化为 JSON。若选用了 `async def` 或包含 `yield` 的函数，网关拿到的是协程或生成器对象，请求会返回 HTTP 500。开发分支会在监听前根据可用的 [Python 代码标志](https://docs.python.org/3/library/inspect.html#code-objects-bit-flags)识别这些函数，在标准错误流的 JSON 中指出名称和类型，并返回退出码 2。请用同步函数返回最终结果。网关启动时不会试调用处理函数，如果同步函数在执行时返回了无法序列化的值，仍会在请求阶段报错。

执行 `.py` 模块或查找函数时遇到普通 Python 异常，命令会在监听端口前以退出码 2 结束。标准错误流中的 JSON 用 `handler_error.type` 标明错误类型。根据 Python 提供的信息，语法错误可附带文件名、行号和列号（`file`、`line`、`column`），导入错误可附带符合 Python 标识符规则的模块名（`module`）。

遇到其他初始化错误时，可查看 `file` 中的处理模块文件名和 `line` 中可用的最内层调用行号。例如，启动时执行 `rate = int(os.environ["RATE"])`，缺少变量会报 `KeyError`，值无法转换成整数会报 `ValueError`。命令省略回溯、源码行和异常原文，避免在这条诊断中打印配置值。处理模块及其依赖自行打印的内容仍会显示。显式退出和键盘中断的行为不变。

开发分支的 `gateway-client` 新生成的客户端遇到 `NaN`、`Infinity` 或 `-Infinity` 时会在发送前抛出 `TypeError`，避免这些数值被静默转换成 `null`。显式传入的 `null` 仍然有效。已有客户端需要重新生成，因为服务端无法还原已经转换成 `null` 的数值。若请求中的 `1e400` 等数字在解析时溢出为无穷大，服务端会在调用业务函数前返回 HTTP 400。详见[数值输入说明](protection.md#checking-numeric-inputs)。

新生成的客户端会按 UTF-8 字节数检查完整 JSON 请求体，包含 `nonce`、字段名和转义字符。上限为 8,192 字节。例如，传入 `"界".repeat(3000)` 时，请求体共 9,055 字节。客户端在发送前抛出 `RangeError`，可查看 `error.requestBytes` 和 `error.maxRequestBytes`。请求未发出，因此没有 HTTP 状态码。已有客户端需要重新生成，详见[请求大小说明](protection.md#checking-request-size)。

开发分支的 `gateway-client` 新生成的客户端会在 HTTP 响应错误中提供 `error.status`。例如，网关返回空的 503 响应时可以直接判断状态码。成功响应必须包含 JSON 字段 `result`，其值可以是 `null`、`false` 或 `0`。网络中断或超时仍可能没有状态码。已有客户端需要重新生成到新文件，详见[响应处理说明](protection.md#handling-client-responses)。

如果 Python 处理函数返回 `10**400`，Node 会将这个整数解析为 `Infinity`，再次写入 JSON 时变成 `null`。新生成的客户端发现成功响应的 `result` 中有非有限数值时，会抛出带 `status` 的 `RangeError`，即使该值嵌套在数组或对象中也是如此。此时 HTTP 状态码可能为 200。有限数值仍可能损失精度，需要精确保留的大整数标识符可由处理函数以十进制字符串返回。
