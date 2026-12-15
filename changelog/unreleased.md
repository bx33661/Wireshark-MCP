# Unreleased

## English

### Fixed

- `wireshark_filter_save`, `wireshark_extract_frames`, `wireshark_editcap_trim`, `wireshark_editcap_time_shift`, `wireshark_editcap_deduplicate`, and `wireshark_merge_pcaps` could overwrite an input capture if the output referred to the same file. They now reject that output before running the external command.
- `wireshark_yara_scan` with `dest_dir` overwrote files of the same name already in that directory, such as objects exported from another capture (regression in 4.1.0). It now keeps them, saves the new file as `name(N).ext`, and reports the saved name as `saved_as` in each finding's `details`.
- `wireshark_merge_pcaps`, `wireshark_filter_save`, `wireshark_extract_frames`, `wireshark_editcap_trim`, `wireshark_editcap_time_shift`, and `wireshark_editcap_deduplicate` left a partly written output under the requested name when the command failed or timed out, for example a merge that stopped at a damaged input. They now write to a temporary `.partial-` file next to the output and move it into place only after the command succeeds, so a failed call leaves an existing output unchanged. They also reject an `output_file` that is a symbolic link, which they used to write through.

## 中文

### 修复

- `wireshark_filter_save`、`wireshark_extract_frames`、`wireshark_editcap_trim`、`wireshark_editcap_time_shift`、`wireshark_editcap_deduplicate` 和 `wireshark_merge_pcaps` 在输出路径指向输入抓包文件时可能覆盖该输入文件。现在这些工具会在运行外部命令前拒绝此类输出。
- `wireshark_yara_scan` 在指定 `dest_dir` 时会覆盖该目录中的同名文件，例如从其他抓包文件导出的对象（4.1.0 引入的回归）。现在会保留已有文件，将新文件保存为 `name(N).ext`，并在每条发现的 `details` 中通过 `saved_as` 给出实际保存的文件名。
- `wireshark_merge_pcaps`、`wireshark_filter_save`、`wireshark_extract_frames`、`wireshark_editcap_trim`、`wireshark_editcap_time_shift` 和 `wireshark_editcap_deduplicate` 在命令失败或超时时，会以请求的文件名留下只写了一部分的输出，例如在遇到损坏的输入文件时中途停止的合并结果。现在这些工具先写入输出文件旁的 `.partial-` 临时文件，只有命令成功后才将其移到目标位置，因此失败的调用不会改动已有的输出文件。这些工具还会拒绝本身是符号链接的 `output_file`，此前会通过该链接写入目标文件。
