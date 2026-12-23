# Unreleased

## English

### Fixed

- `wireshark_list_interfaces` keeps extcap interfaces when Npcap is missing. `dumpcap -D` exits with an empty list in that case; the tool asks `tshark -D` next and returns the interfaces it printed, along with the Npcap error. `wireshark-mcp doctor` reports the same missing driver on Windows.
- On Windows, when a capture file exists but tshark says it does not, and the path is longer than the legacy MAX_PATH limit of 259 characters, the error explains that limit. tshark 4.6 does not open these paths, including with a `\\?\` prefix.
- `wireshark_filter_save`, `wireshark_extract_frames`, `wireshark_editcap_trim`, `wireshark_editcap_time_shift`, `wireshark_editcap_deduplicate`, and `wireshark_merge_pcaps` could overwrite an input capture if the output referred to the same file. They now reject that output before running the external command.
- `wireshark_yara_scan` with `dest_dir` overwrote files of the same name already in that directory, such as objects exported from another capture (regression in 4.1.0). It now keeps them, saves the new file as `name(N).ext`, and reports the saved name as `saved_as` in each finding's `details`.
- `wireshark_merge_pcaps`, `wireshark_filter_save`, `wireshark_extract_frames`, `wireshark_editcap_trim`, `wireshark_editcap_time_shift`, and `wireshark_editcap_deduplicate` left a partly written output under the requested name when the command failed or timed out, for example a merge that stopped at a damaged input. They now write to a temporary `.partial-` file next to the output and move it into place only after the command succeeds, so a failed call leaves an existing output unchanged. They also reject an `output_file` that is a symbolic link, which they used to write through.
- `wireshark_export_objects` failed on captures whose packet list exceeded the 16 MiB output limit, which also failed `wireshark_yara_scan`. It no longer prints the packet list. It exports into a temporary folder inside `dest_dir`, moves the files into `dest_dir` without replacing existing ones, and returns the names and sizes of the files it saved, so calls running at the same time no longer report each other's files. When tshark fails or times out, no exported object is added to `dest_dir` and existing files are kept, and a capture cut short from which no object was exported is now reported as an error.
- `wireshark_text2pcap_import` could overwrite its input text file if `output_file` referred to the same file. It now rejects that output before running `text2pcap`, with the same output checks as the other capture-writing tools, which also reject an `output_file` that is a symbolic link or an existing file that is not writable.
- `wireshark_yara_scan` reported complete coverage for a capture cut short, although objects after the cut were not exported or scanned. It now reports `partial` coverage, sets `truncated`, and puts a warning at the top of the summary.
- `wireshark_scan_file_signatures` and `wireshark_detect_exfiltration` reported `[OK]` with nothing detected when every lookup failed, for example when `pcap_file` did not exist, was outside the allowed directories, or was not a capture. The failures appeared only in `warnings` or `coverage.failed_checks`. They now return the lookup's error, as the other analysis tools do. When only some lookups fail, the result is unchanged: `partial` coverage that lists the failed lookups.
- Tools ignored arguments that are not in their schema, so a call with a misspelled name, such as `filter` instead of `display_filter`, returned unfiltered results as a success. Such calls now fail with `InvalidParameter`, naming the unknown arguments and the accepted ones, before the tool runs.

## 中文

### 修复

- 未安装 Npcap 时，`wireshark_list_interfaces` 仍会返回 extcap 接口。此时 `dumpcap -D` 会直接退出且列表为空；该工具会再调用 `tshark -D`，返回它已经打印出的接口，并附上 Npcap 错误。`wireshark-mcp doctor` 在 Windows 上也会报告缺少这个驱动。
- 在 Windows 上，抓包文件存在但 tshark 称其不存在，且路径超过传统 MAX_PATH 上限（259 个字符）时，错误会说明这个限制。tshark 4.6 打不开这类路径，加上 `\\?\` 前缀也不行。
- `wireshark_filter_save`、`wireshark_extract_frames`、`wireshark_editcap_trim`、`wireshark_editcap_time_shift`、`wireshark_editcap_deduplicate` 和 `wireshark_merge_pcaps` 在输出路径指向输入抓包文件时可能覆盖该输入文件。现在这些工具会在运行外部命令前拒绝此类输出。
- `wireshark_yara_scan` 在指定 `dest_dir` 时会覆盖该目录中的同名文件，例如从其他抓包文件导出的对象（4.1.0 引入的回归）。现在会保留已有文件，将新文件保存为 `name(N).ext`，并在每条发现的 `details` 中通过 `saved_as` 给出实际保存的文件名。
- `wireshark_merge_pcaps`、`wireshark_filter_save`、`wireshark_extract_frames`、`wireshark_editcap_trim`、`wireshark_editcap_time_shift` 和 `wireshark_editcap_deduplicate` 在命令失败或超时时，会以请求的文件名留下只写了一部分的输出，例如在遇到损坏的输入文件时中途停止的合并结果。现在这些工具先写入输出文件旁的 `.partial-` 临时文件，只有命令成功后才将其移到目标位置，因此失败的调用不会改动已有的输出文件。这些工具还会拒绝本身是符号链接的 `output_file`，此前会通过该链接写入目标文件。
- 当数据包列表超过 16 MiB 输出上限时，`wireshark_export_objects` 会失败，`wireshark_yara_scan` 也随之失败。现在该工具不再输出数据包列表，而是先导出到 `dest_dir` 中的临时文件夹，再在不替换已有文件的情况下移入 `dest_dir`，并返回已保存文件的名称和大小，因此同时运行的调用不会再报告彼此的文件。tshark 失败或超时时，不会向 `dest_dir` 添加任何导出对象，已有文件保持不变；对于被截断且没有导出任何对象的抓包文件，现在会返回错误。
- `wireshark_text2pcap_import` 在 `output_file` 指向输入文本文件时可能覆盖该输入文件。现在它在运行 `text2pcap` 前拒绝此类输出，并使用与其他抓包写入工具相同的输出检查，因此也会拒绝本身是符号链接或不可写的已有 `output_file`。
- 对于被截断的抓包文件，`wireshark_yara_scan` 会报告完整覆盖，但截断位置之后的对象并未被导出或扫描。现在它会报告 `partial` 覆盖，设置 `truncated`，并在摘要开头给出警告。
- 当所有查询都失败时，例如 `pcap_file` 不存在、位于允许目录之外或不是抓包文件，`wireshark_scan_file_signatures` 和 `wireshark_detect_exfiltration` 会以 `[OK]` 报告未检测到任何内容，失败只出现在 `warnings` 或 `coverage.failed_checks` 中。现在它们会像其他分析工具一样返回查询的错误。只有部分查询失败时，结果保持不变：报告 `partial` 覆盖并列出失败的查询。
- 工具会忽略不在其 schema 中的参数，因此写错参数名的调用（例如把 `display_filter` 写成 `filter`）会把未过滤的结果当作成功返回。现在此类调用会在工具运行前以 `InvalidParameter` 失败，并列出未知参数和可接受的参数。
