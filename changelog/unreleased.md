# Unreleased

## English

### Fixed

- `wireshark_filter_save`, `wireshark_extract_frames`, `wireshark_editcap_trim`, `wireshark_editcap_time_shift`, `wireshark_editcap_deduplicate`, and `wireshark_merge_pcaps` could overwrite an input capture if the output referred to the same file. They now reject that output before running the external command.

## 中文

### 修复

- `wireshark_filter_save`、`wireshark_extract_frames`、`wireshark_editcap_trim`、`wireshark_editcap_time_shift`、`wireshark_editcap_deduplicate` 和 `wireshark_merge_pcaps` 在输出路径指向输入抓包文件时可能覆盖该输入文件。现在这些工具会在运行外部命令前拒绝此类输出。
