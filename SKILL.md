---
name: prompt-injection-diagnostic
description: 对智能体项目做提示注入与数据外泄防御的只读体检，输出分级发现项与整改建议，报告不含文件内容可安全外发。
---

# 提示注入体检（Prompt Injection Diagnostic）

当用户要检查一个 AI 智能体项目的提示注入防御、敏感数据外泄风险时使用。只读扫描，不修改项目；报告只含文件名、计数、模式名与建议。

## 用法

```bash
python3 prompt_injection_diagnose.py <project_dir> [--json]
```

## 输出说明

生成 prompt_injection_diag_reports/ 下的 Markdown 与 JSON 报告；findings 带 PI-* 稳定编号、严重级别与自修复工时估计。
