# Unreleased

## English

### Fixed

- `wireshark_filter_save`, `wireshark_extract_frames`, `wireshark_editcap_trim`, `wireshark_editcap_time_shift`, `wireshark_editcap_deduplicate`, and `wireshark_merge_pcaps` could overwrite an input capture if the output referred to the same file. They now reject that output before running the external command.
- `wireshark_yara_scan` with `dest_dir` overwrote files of the same name already in that directory, such as objects exported from another capture (regression in 4.1.0). It now keeps them, saves the new file as `name(N).ext`, and reports the saved name as `saved_as` in each finding's `details`.

## 中文

### 修复

- `wireshark_filter_save`、`wireshark_extract_frames`、`wireshark_editcap_trim`、`wireshark_editcap_time_shift`、`wireshark_editcap_deduplicate` 和 `wireshark_merge_pcaps` 在输出路径指向输入抓包文件时可能覆盖该输入文件。现在这些工具会在运行外部命令前拒绝此类输出。
- `wireshark_yara_scan` 在指定 `dest_dir` 时会覆盖该目录中的同名文件，例如从其他抓包文件导出的对象（4.1.0 引入的回归）。现在会保留已有文件，将新文件保存为 `name(N).ext`，并在每条发现的 `details` 中通过 `saved_as` 给出实际保存的文件名。
